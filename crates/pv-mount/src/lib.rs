//! Монтирование расшифрованного тома как диска через WinFsp.
//!
//! Реализует файловую систему поверх `VaultStore` (файлы **и каталоги**): содержимое тома
//! видно на смонтированном диске (например, `Z:`), читается/пишется на лету (XTS в pv-core),
//! изменения сразу сохраняются в зашифрованный `vault.bin`.
//!
//! Стратегия блокировки — `CoarseGuard` (WinFsp сериализует все колбэки), поэтому состояние
//! под обычным `Mutex`, без гонок. Ключи живут только на Rust-стороне.

#![cfg(feature = "winfsp")]

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use pv_core::{normalize_path, open_volume, EncryptedVolume, FileBackend, Header, VaultStore, BlockBackend};
#[cfg(windows)]
use pv_core::RawBackend;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{CoarseGuard, FileSystemHost, VolumeParams};
use winfsp::{FspError, U16CStr};
use winfsp_sys::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES};

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    ERROR_SUCCESS, STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
};
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
/// create_options: объект открывается/создаётся как каталог.
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// cleanup flags: объект помечен на удаление.
const FSP_CLEANUP_DELETE: u32 = 0x0000_0001;

type FspResult<T> = winfsp::Result<T>;

/// Диагностическая трассировка колбэков (включается переменной окружения `PV_TRACE=1`).
macro_rules! trace {
    ($($arg:tt)*) => {
        if std::env::var_os("PV_TRACE").is_some() {
            eprintln!("[pv-mount] {}", format!($($arg)*));
        }
    };
}

/// Ошибка ввода-вывода тома → NTSTATUS через FspError.
fn vault_err() -> FspError {
    std::io::Error::other("vault i/o").into()
}

/// WinFsp-рантайм установлен отдельной DLL в каталоге установки, которого нет ни в PATH, ни
/// рядом с exe. Подгружаем её по пути из реестра ДО `winfsp_init` (без фичи `system`, которая
/// тянет отсутствующую SDK-часть для линковки).
fn preload_winfsp_dll() {
    let mut buf = [0u16; 260];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            windows::core::w!("SOFTWARE\\WOW6432Node\\WinFsp"),
            windows::core::w!("InstallDir"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return;
    }
    let chars = (size as usize / std::mem::size_of::<u16>()).saturating_sub(1);
    let dir = String::from_utf16_lossy(&buf[..chars]);
    let sep = if dir.ends_with('\\') { "" } else { "\\" };
    let wide = HSTRING::from(format!("{dir}{sep}bin\\winfsp-x64.dll").as_str());
    // Ошибку игнорируем: winfsp_init() ниже даст осмысленную ошибку, если DLL так и не нашлась.
    unsafe {
        let _ = LoadLibraryW(PCWSTR(wide.as_ptr()));
    }
}

/// Разрешительный security descriptor: SYSTEM, Administrators и Все — полный доступ.
/// Без него Windows считает диск требующим прав администратора для записи (окно UAC).
fn default_security_descriptor() -> &'static [u8] {
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR};
    static SD: OnceLock<Vec<u8>> = OnceLock::new();
    SD.get_or_init(|| unsafe {
        let mut psd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::w!("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)"),
            1, // SDDL_REVISION_1
            &mut psd,
            None,
        )
        .expect("build default security descriptor");
        let len = GetSecurityDescriptorLength(psd) as usize;
        // Одноразовая утечка LocalAlloc-буфера незначительна (кэшируется на процесс).
        std::slice::from_raw_parts(psd.0 as *const u8, len).to_vec()
    })
}

/// Скопировать SD в буфер WinFsp (если дан и вмещает) и вернуть его размер в байтах.
fn write_security_descriptor(buffer: Option<&mut [c_void]>) -> u64 {
    let sd = default_security_descriptor();
    if let Some(buf) = buffer {
        if buf.len() >= sd.len() {
            unsafe {
                std::ptr::copy_nonoverlapping(sd.as_ptr(), buf.as_mut_ptr().cast::<u8>(), sd.len());
            }
        }
    }
    sd.len() as u64
}

fn now_filetime() -> u64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    // FILETIME: 100-нс интервалы с 1601-01-01.
    (secs + 11_644_473_600) * 10_000_000
}

fn fill_file_info(fi: &mut FileInfo, is_dir: bool, size: u64, time: u64) {
    fi.file_attributes = if is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_NORMAL };
    fi.reparse_tag = 0;
    fi.allocation_size = size.div_ceil(4096) * 4096;
    fi.file_size = size;
    fi.creation_time = time;
    fi.last_access_time = time;
    fi.last_write_time = time;
    fi.change_time = time;
    fi.index_number = 0;
    fi.hard_links = 0;
    fi.ea_size = 0;
}

/// Записать имя в элемент каталога **без** завершающего NUL.
///
/// `WideNameInfo::set_name` добавляет NUL и включает его в длину записи, из-за чего Windows
/// видит имя с встроенным нулевым символом (обход каталогов ломается). WinFsp ожидает длину
/// имени без терминатора, поэтому пишем сырые UTF-16 байты сами.
fn set_entry_name(di: &mut DirInfo<255>, name: &str) -> FspResult<()> {
    let wide: Vec<u16> = name.encode_utf16().collect();
    di.set_name_raw(wide.as_slice())
}

/// Путь WinFsp (`\`, `\dir\name`) → нормализованный ключ хранилища (`""`, `dir/name`).
fn key_of(name: &U16CStr) -> String {
    normalize_path(&name.to_string_lossy())
}

/// Открытый хэндл: каталог (с буфером перечисления) либо файл. В обоих — ключ хранилища.
pub enum Handle {
    Dir(String, DirBuffer),
    File(String),
}

pub enum AppBackend {
    File(FileBackend),
    #[cfg(windows)]
    Raw(RawBackend),
}

impl BlockBackend for AppBackend {
    fn sector_size(&self) -> usize {
        match self {
            AppBackend::File(b) => b.sector_size(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.sector_size(),
        }
    }
    fn sector_count(&self) -> u64 {
        match self {
            AppBackend::File(b) => b.sector_count(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.sector_count(),
        }
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.read_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.read_sector(index, buf),
        }
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.write_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.write_sector(index, buf),
        }
    }
    fn write_sectors(&mut self, first: u64, buf: &[u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.write_sectors(first, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.write_sectors(first, buf),
        }
    }
}

struct Inner {
    volume: EncryptedVolume<AppBackend>,
    store: VaultStore,
    created_time: u64,
}

impl Inner {
    fn save(&mut self) -> FspResult<()> {
        self.store.save(&mut self.volume).map_err(|_| vault_err())
    }

    /// Проверить, что родительский каталог существует.
    fn require_parent(&self, key: &str) -> FspResult<()> {
        let parent = pv_core::parent_of(key);
        if parent.is_empty() || self.store.is_dir(parent) {
            Ok(())
        } else {
            Err(STATUS_OBJECT_PATH_NOT_FOUND.into())
        }
    }
}

/// Файловая система тома для WinFsp.
pub struct VaultFs {
    inner: Mutex<Inner>,
    total_size: u64,
}

impl FileSystemContext for VaultFs {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let inner = self.inner.lock().unwrap();
        let key = key_of(file_name);
        trace!("get_security_by_name({key:?})");
        let is_dir = if inner.store.is_dir(&key) {
            true
        } else if inner.store.is_file(&key) {
            false
        } else {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND.into());
        };
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: write_security_descriptor(security_descriptor),
            attributes: if is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_NORMAL },
        })
    }

    fn get_security(
        &self,
        _context: &Self::FileContext,
        security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        Ok(write_security_descriptor(security_descriptor))
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let inner = self.inner.lock().unwrap();
        let key = key_of(file_name);
        trace!("open({key:?}, create_options={create_options:#x})");

        if inner.store.is_dir(&key) {
            fill_file_info(file_info.as_mut(), true, 0, inner.created_time);
            return Ok(Handle::Dir(key, DirBuffer::new()));
        }
        match inner.store.get(&key) {
            Some(data) => {
                if create_options & FILE_DIRECTORY_FILE != 0 {
                    return Err(STATUS_NOT_A_DIRECTORY.into());
                }
                fill_file_info(file_info.as_mut(), false, data.len() as u64, inner.created_time);
                Ok(Handle::File(key))
            }
            None => Err(STATUS_OBJECT_NAME_NOT_FOUND.into()),
        }
    }

    fn close(&self, _context: Self::FileContext) {}

    #[allow(clippy::too_many_arguments)]
    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let mut inner = self.inner.lock().unwrap();
        let key = key_of(file_name);
        if key.is_empty() {
            return Err(STATUS_ACCESS_DENIED.into()); // корень уже существует
        }
        if inner.store.exists(&key) {
            return Err(STATUS_OBJECT_NAME_COLLISION.into());
        }
        inner.require_parent(&key)?;

        if create_options & FILE_DIRECTORY_FILE != 0 {
            inner.store.add_dir(&key);
            inner.save()?;
            fill_file_info(file_info.as_mut(), true, 0, inner.created_time);
            Ok(Handle::Dir(key, DirBuffer::new()))
        } else {
            inner.store.put(key.clone(), Vec::new());
            inner.save()?;
            fill_file_info(file_info.as_mut(), false, 0, inner.created_time);
            Ok(Handle::File(key))
        }
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        if flags & FSP_CLEANUP_DELETE == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        let removed = match context {
            Handle::File(key) => inner.store.remove(key),
            Handle::Dir(key, _) => inner.store.remove_dir(key),
        };
        if removed {
            let _ = inner.save();
        }
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        let inner = self.inner.lock().unwrap();
        match context {
            Handle::Dir(_, _) => fill_file_info(file_info, true, 0, inner.created_time),
            Handle::File(key) => {
                let size = inner
                    .store
                    .get(key)
                    .map(|d| d.len() as u64)
                    .ok_or::<FspError>(STATUS_OBJECT_NAME_NOT_FOUND.into())?;
                fill_file_info(file_info, false, size, inner.created_time);
            }
        }
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        // Метки времени в MVP не хранятся; отвечаем текущим состоянием, чтобы копирование
        // в проводнике (которое ставит времена) не падало.
        self.get_file_info(context, file_info)
    }

    fn flush(&self, _context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> FspResult<()> {
        // Каждая запись уже сохраняется в том; здесь только заполняем file_info.
        let inner = self.inner.lock().unwrap();
        fill_file_info(file_info, false, 0, inner.created_time);
        Ok(())
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let Handle::File(key) = context else {
            return Err(STATUS_FILE_IS_A_DIRECTORY.into());
        };
        if !inner.store.is_file(key) {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND.into());
        }
        inner.store.put(key.clone(), Vec::new());
        inner.save()?;
        fill_file_info(file_info, false, 0, inner.created_time);
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        let Handle::Dir(key, dir_buffer) = context else {
            return Err(STATUS_NOT_A_DIRECTORY.into());
        };
        let inner = self.inner.lock().unwrap();

        // Наполняем буфер один раз за перечисление; дальше только читаем по маркеру.
        if let Ok(lock) = dir_buffer.acquire(marker.is_none(), None) {
            if !key.is_empty() {
                // Для не-корневых каталогов Windows ожидает "." и "..".
                for dot in [".", ".."] {
                    let mut di = DirInfo::<255>::new();
                    set_entry_name(&mut di, dot)?;
                    fill_file_info(di.file_info_mut(), true, 0, inner.created_time);
                    lock.write(&mut di)?;
                }
            }
            for entry in inner.store.children(key) {
                let mut di = DirInfo::<255>::new();
                set_entry_name(&mut di, &entry.name)?;
                fill_file_info(di.file_info_mut(), entry.is_dir, entry.size, inner.created_time);
                lock.write(&mut di)?;
            }
        }
        Ok(dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let from = key_of(file_name);
        let to = key_of(new_file_name);
        trace!("rename({from:?} -> {to:?}, replace={replace_if_exists})");
        if from.is_empty() || to.is_empty() {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        if !inner.store.exists(&from) {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND.into());
        }
        if inner.store.exists(&to) {
            if !replace_if_exists || inner.store.is_dir(&to) {
                return Err(STATUS_OBJECT_NAME_COLLISION.into());
            }
            inner.store.remove(&to);
        }
        inner.require_parent(&to)?;
        if !inner.store.rename(&from, &to) {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        inner.save()?;
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        _delete_file: bool,
    ) -> FspResult<()> {
        let inner = self.inner.lock().unwrap();
        match context {
            Handle::File(_) => Ok(()),
            Handle::Dir(key, _) => {
                if key.is_empty() {
                    Err(STATUS_ACCESS_DENIED.into()) // корень не удаляем
                } else if inner.store.dir_is_empty(key) {
                    Ok(())
                } else {
                    Err(STATUS_DIRECTORY_NOT_EMPTY.into())
                }
            }
        }
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let Handle::File(key) = context else {
            return Err(STATUS_FILE_IS_A_DIRECTORY.into());
        };
        let mut data = inner
            .store
            .get(key)
            .map(<[u8]>::to_vec)
            .ok_or::<FspError>(STATUS_OBJECT_NAME_NOT_FOUND.into())?;
        if !set_allocation_size {
            data.resize(new_size as usize, 0);
            let new_len = data.len() as u64;
            inner.store.put(key.clone(), data);
            inner.save()?;
            fill_file_info(file_info, false, new_len, inner.created_time);
        } else {
            fill_file_info(file_info, false, data.len() as u64, inner.created_time);
        }
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        let inner = self.inner.lock().unwrap();
        let Handle::File(key) = context else {
            return Err(STATUS_INVALID_PARAMETER.into());
        };
        let data = inner.store.get(key).ok_or::<FspError>(STATUS_OBJECT_NAME_NOT_FOUND.into())?;
        if offset >= data.len() as u64 {
            return Err(STATUS_END_OF_FILE.into());
        }
        let start = offset as usize;
        let n = std::cmp::min(buffer.len(), data.len() - start);
        buffer[..n].copy_from_slice(&data[start..start + n]);
        Ok(n as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        let mut inner = self.inner.lock().unwrap();
        let Handle::File(key) = context else {
            return Err(STATUS_FILE_IS_A_DIRECTORY.into());
        };
        let mut data = inner
            .store
            .get(key)
            .map(<[u8]>::to_vec)
            .ok_or::<FspError>(STATUS_OBJECT_NAME_NOT_FOUND.into())?;

        let off = if write_to_eof { data.len() as u64 } else { offset };

        if constrained_io {
            // Не расширять файл: писать только в пределах текущего размера.
            if off >= data.len() as u64 {
                fill_file_info(file_info, false, data.len() as u64, inner.created_time);
                return Ok(0);
            }
            let end = std::cmp::min(off as usize + buffer.len(), data.len());
            let n = end - off as usize;
            data[off as usize..end].copy_from_slice(&buffer[..n]);
            let len = data.len() as u64;
            inner.store.put(key.clone(), data);
            inner.save()?;
            fill_file_info(file_info, false, len, inner.created_time);
            return Ok(n as u32);
        }

        let end = off as usize + buffer.len();
        if end > data.len() {
            data.resize(end, 0);
        }
        data[off as usize..end].copy_from_slice(buffer);
        let len = data.len() as u64;
        inner.store.put(key.clone(), data);
        inner.save()?;
        fill_file_info(file_info, false, len, inner.created_time);
        Ok(buffer.len() as u32)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        let inner = self.inner.lock().unwrap();
        let used = inner.store.total_bytes();
        out_volume_info.total_size = self.total_size;
        out_volume_info.free_size = self.total_size.saturating_sub(used);
        out_volume_info.set_volume_label("PanicVault");
        Ok(())
    }
}

/// Найти RAW-флешку с этим томом среди всех физических дисков — по содержимому, а не по
/// номеру устройства (устойчиво к смене `\\.\PhysicalDriveX`).
///
/// Мастер-ключ выводится из заголовка+пароля **один раз**, затем на каждом диске читается
/// только сектор 0 (read-only, безопасно для чужих дисков) и проверяется, расшифровывается ли
/// он в валидный каталог тома. Никаких меток на устройстве не нужно — отрицаемость сохраняется.
#[cfg(windows)]
pub fn find_raw_vault(header_bytes: &[u8], password: &[u8]) -> Option<String> {
    let header = Header::decode(header_bytes).ok()?;
    let master_key = header.open(password, None).ok()?; // Argon2id один раз
    find_raw_vault_with_key(&master_key, header.sector_size as usize)
}

/// Найти устройство по уже выведенному мастер-ключу (без повторного Argon2id).
///
/// Скан строго **read-only**: чужие диски (включая системный) только читаются — испортить
/// их невозможно. Совпадение подтверждается 64-битной магией `PVSTORE` в расшифрованном
/// секторе 0, поэтому ложное совпадение практически исключено (~2^-64).
#[cfg(windows)]
pub fn find_raw_vault_with_key(master_key: &[u8], sector_size: usize) -> Option<String> {
    for idx in 0..=31u32 {
        let path = format!("\\\\.\\PhysicalDrive{idx}");
        let Ok(backend) = RawBackend::open_readonly(&path, sector_size) else {
            continue; // нет такого диска / нет прав — пропускаем
        };
        let Ok(vol) = EncryptedVolume::new(backend, master_key) else {
            continue;
        };
        if VaultStore::load(&vol).is_ok() {
            return Some(path); // сектор 0 расшифровался в валидный store → это наш том
        }
    }
    None
}

/// Открыть том и смонтировать его в `mount_point` (например, `"Z:"`).
///
/// `vault_path` может быть файлом, `\\.\PhysicalDriveX`, либо `"auto"` — тогда нужная RAW-флешка
/// ищется по содержимому среди всех дисков (см. [`find_raw_vault`]).
///
/// Возвращает живой `FileSystemHost`; пока он не сброшен (drop) или не вызван `unmount`,
/// диск примонтирован. Ключи держатся внутри `VaultFs`.
pub fn mount_vault(
    vault_path: &str,
    header_path: &str,
    password: &str,
    mount_point: &str,
) -> Result<FileSystemHost<VaultFs, CoarseGuard>, String> {
    preload_winfsp_dll();
    winfsp::winfsp_init().map_err(|e| format!("winfsp init: {e:?}"))?;

    let header_bytes = std::fs::read(header_path).map_err(|e| format!("read header: {e}"))?;
    let header = Header::decode(&header_bytes).map_err(|e| format!("decode header: {e}"))?;
    let sector_size = header.sector_size as usize;

    // "auto" → найти нужную RAW-флешку по содержимому (устойчиво к смене номера PhysicalDriveX).
    let resolved;
    let vault_path: &str = if vault_path == "auto" {
        #[cfg(windows)]
        {
            // 1) Проверяем пароль по заголовку — отдельная понятная ошибка.
            let master_key = header
                .open(password.as_bytes(), None)
                .map_err(|_| "wrong password or corrupt header".to_string())?;
            // 2) Ищем устройство этим ключом (read-only-скан, чужие диски не трогаем).
            resolved = find_raw_vault_with_key(&master_key, sector_size).ok_or_else(|| {
                "vault device not found — is the flash plugged in, and are you running elevated?"
                    .to_string()
            })?;
            resolved.as_str()
        }
        #[cfg(not(windows))]
        {
            return Err("auto device is Windows-only".into());
        }
    } else {
        vault_path
    };

    let is_raw = vault_path.starts_with("\\\\.\\PhysicalDrive");
    let backend = if is_raw {
        #[cfg(windows)]
        {
            AppBackend::Raw(RawBackend::open(vault_path, sector_size).map_err(|e| format!("raw open: {e}"))?)
        }
        #[cfg(not(windows))]
        {
            return Err("Raw backend not supported".into());
        }
    } else {
        AppBackend::File(FileBackend::open(vault_path, sector_size).map_err(|e| format!("open vault: {e}"))?)
    };
    let volume = open_volume(&header_bytes, password.as_bytes(), None, backend)
        .map_err(|_| "wrong password or corrupt data".to_string())?;
    let store = VaultStore::load(&volume).map_err(|e| format!("load store: {e}"))?;
    let total = volume.sector_count().saturating_mul(volume.sector_size() as u64);

    let now = now_filetime();
    let fs =
        VaultFs { inner: Mutex::new(Inner { volume, store, created_time: now }), total_size: total };

    let mut vp = VolumeParams::new();
    vp.sector_size(sector_size as u16)
        .sectors_per_allocation_unit(1)
        .max_component_length(255)
        .volume_creation_time(now)
        .volume_serial_number(0x5041_4e49)
        .file_info_timeout(1000)
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(false)
        .post_cleanup_when_modified_only(true)
        .flush_and_purge_on_cleanup(true)
        .filesystem_name("PanicVault");

    let mut host =
        FileSystemHost::<VaultFs, CoarseGuard>::new(vp, fs).map_err(|e| format!("create fs: {e}"))?;
    host.mount(mount_point).map_err(|e| format!("mount: {e}"))?;
    host.start().map_err(|e| format!("start: {e}"))?;
    Ok(host)
}
