//! Монтирование расшифрованного тома как диска через WinFsp.
//!
//! Реализует плоскую (без подкаталогов) файловую систему поверх `VaultStore`: файлы тома
//! видны как содержимое смонтированного диска (например, `Z:`), читаются/пишутся на лету
//! (XTS в pv-core), изменения сразу сохраняются в зашифрованный `vault.bin`.
//!
//! Стратегия блокировки — `CoarseGuard` (WinFsp сериализует все колбэки), поэтому состояние
//! под обычным `Mutex`, без гонок. Ключи живут только на Rust-стороне.
//!
//! Ограничение MVP: плоское пространство имён (ключи с `\` или `/` в mount не показываются;
//! доступны в самом приложении). Подкаталоги — следующий шаг.

use std::ffi::c_void;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use pv_core::{open_volume, EncryptedVolume, FileBackend, Header, VaultStore};
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{CoarseGuard, FileSystemHost, VolumeParams};
use winfsp::{FspError, U16CStr};
use winfsp_sys::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES};

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    ERROR_SUCCESS, STATUS_ACCESS_DENIED, STATUS_END_OF_FILE, STATUS_INVALID_PARAMETER,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
/// create_options: файл открывается как каталог.
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// cleanup flags: файл помечен на удаление.
const FSP_CLEANUP_DELETE: u32 = 0x0000_0001;

type FspResult<T> = winfsp::Result<T>;

/// Ошибка ввода-вывода тома → NTSTATUS через FspError.
fn vault_err() -> FspError {
    std::io::Error::new(std::io::ErrorKind::Other, "vault i/o").into()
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

/// Разбор пути WinFsp (`\`, `\name`) в ключ каталога.
enum PathKind {
    Root,
    File(String),
}

fn parse_path(name: &U16CStr) -> PathKind {
    let s = name.to_string_lossy();
    let trimmed = s.trim_start_matches('\\');
    if trimmed.is_empty() {
        PathKind::Root
    } else {
        PathKind::File(trimmed.to_string())
    }
}

/// Открытый хэндл: корень (с буфером каталога) либо файл (по имени-ключу).
pub enum Handle {
    Root(DirBuffer),
    File(String),
}

struct Inner {
    volume: EncryptedVolume<FileBackend>,
    store: VaultStore,
    created_time: u64,
}

impl Inner {
    fn save(&mut self) -> FspResult<()> {
        self.store.save(&mut self.volume).map_err(|_| vault_err())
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
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let inner = self.inner.lock().unwrap();
        match parse_path(file_name) {
            PathKind::Root => Ok(FileSecurity {
                reparse: false,
                sz_security_descriptor: 0,
                attributes: FILE_ATTRIBUTE_DIRECTORY,
            }),
            PathKind::File(key) => {
                if inner.store.get(&key).is_some() {
                    Ok(FileSecurity {
                        reparse: false,
                        sz_security_descriptor: 0,
                        attributes: FILE_ATTRIBUTE_NORMAL,
                    })
                } else {
                    Err(STATUS_OBJECT_NAME_NOT_FOUND.into())
                }
            }
        }
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let inner = self.inner.lock().unwrap();
        match parse_path(file_name) {
            PathKind::Root => {
                fill_file_info(file_info.as_mut(), true, 0, inner.created_time);
                Ok(Handle::Root(DirBuffer::new()))
            }
            PathKind::File(key) => match inner.store.get(&key) {
                Some(data) => {
                    fill_file_info(file_info.as_mut(), false, data.len() as u64, inner.created_time);
                    Ok(Handle::File(key))
                }
                None => Err(STATUS_OBJECT_NAME_NOT_FOUND.into()),
            },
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
        if create_options & FILE_DIRECTORY_FILE != 0 {
            // Подкаталоги в MVP не поддерживаются.
            return Err(STATUS_ACCESS_DENIED.into());
        }
        let mut inner = self.inner.lock().unwrap();
        match parse_path(file_name) {
            PathKind::Root => Err(STATUS_ACCESS_DENIED.into()),
            PathKind::File(key) => {
                if inner.store.get(&key).is_some() {
                    return Err(STATUS_OBJECT_NAME_COLLISION.into());
                }
                inner.store.put(key.clone(), Vec::new());
                inner.save()?;
                fill_file_info(file_info.as_mut(), false, 0, inner.created_time);
                Ok(Handle::File(key))
            }
        }
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        if flags & FSP_CLEANUP_DELETE != 0 {
            if let Handle::File(key) = context {
                let mut inner = self.inner.lock().unwrap();
                inner.store.remove(key);
                let _ = inner.save();
            }
        }
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        let inner = self.inner.lock().unwrap();
        match context {
            Handle::Root(_) => fill_file_info(file_info, true, 0, inner.created_time),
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
            return Err(STATUS_ACCESS_DENIED.into());
        };
        if inner.store.get(key).is_none() {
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
        let Handle::Root(dir_buffer) = context else {
            return Err(STATUS_NOT_A_DIRECTORY.into());
        };
        let inner = self.inner.lock().unwrap();

        // Наполняем буфер один раз (при marker == None); дальше только читаем.
        if let Ok(lock) = dir_buffer.acquire(marker.is_none(), None) {
            for (name, size) in inner.store.list() {
                if name.contains('\\') || name.contains('/') {
                    continue; // плоское пространство имён
                }
                let mut dir_info = DirInfo::<255>::new();
                dir_info.set_name(&name)?;
                fill_file_info(dir_info.file_info_mut(), false, size, inner.created_time);
                lock.write(&mut dir_info)?;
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
        let (PathKind::File(from), PathKind::File(to)) =
            (parse_path(file_name), parse_path(new_file_name))
        else {
            return Err(STATUS_ACCESS_DENIED.into());
        };
        let data = inner
            .store
            .get(&from)
            .map(<[u8]>::to_vec)
            .ok_or::<FspError>(STATUS_OBJECT_NAME_NOT_FOUND.into())?;
        if inner.store.get(&to).is_some() && !replace_if_exists {
            return Err(STATUS_OBJECT_NAME_COLLISION.into());
        }
        inner.store.remove(&from);
        inner.store.put(to, data);
        inner.save()?;
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        _delete_file: bool,
    ) -> FspResult<()> {
        match context {
            Handle::File(_) => Ok(()),
            Handle::Root(_) => Err(STATUS_ACCESS_DENIED.into()),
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
            return Err(STATUS_ACCESS_DENIED.into());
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
            return Err(STATUS_INVALID_PARAMETER.into());
        };
        let mut data =
            inner.store.get(key).map(<[u8]>::to_vec).ok_or::<FspError>(STATUS_OBJECT_NAME_NOT_FOUND.into())?;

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
        let used: u64 = inner.store.list().iter().map(|(_, s)| *s).sum();
        out_volume_info.total_size = self.total_size;
        out_volume_info.free_size = self.total_size.saturating_sub(used);
        out_volume_info.set_volume_label("PanicVault");
        Ok(())
    }
}

/// Открыть том и смонтировать его в `mount_point` (например, `"Z:"`).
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
    let backend =
        FileBackend::open(vault_path, sector_size).map_err(|e| format!("open vault: {e}"))?;
    let volume = open_volume(&header_bytes, password.as_bytes(), None, backend)
        .map_err(|_| "wrong password or corrupt data".to_string())?;
    let store = VaultStore::load(&volume).map_err(|e| format!("load store: {e}"))?;
    let total = volume.sector_count().saturating_mul(volume.sector_size() as u64);

    let now = now_filetime();
    let fs = VaultFs { inner: Mutex::new(Inner { volume, store, created_time: now }), total_size: total };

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

    let mut host = FileSystemHost::<VaultFs, CoarseGuard>::new(vp, fs)
        .map_err(|e| format!("create fs: {e}"))?;
    host.mount(mount_point).map_err(|e| format!("mount: {e}"))?;
    host.start().map_err(|e| format!("start: {e}"))?;
    Ok(host)
}
