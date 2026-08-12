//! Хранилище файлов внутри тома (каталог путей → байты + набор директорий).
//!
//! Сериализуется и пишется в том **целиком** (с сектора 0). Для MVP этого достаточно;
//! продовый random-access к большим данным придёт вместе с блочным монтированием.
//!
//! Пути нормализованы: разделитель `/`, без ведущего/замыкающего слэша. Директории хранятся
//! явным списком, поэтому пустые папки не теряются.
//!
//! **Регистр:** как в Windows — поиск регистронезависимый, исходный регистр сохраняется.
//! Внутри ключи map'ов приведены к нижнему регистру, а отображаемый путь хранится рядом.
//! Это обязательно: том монтируется как case-insensitive, и ядро Windows передаёт в
//! `rename` путь в верхнем регистре (`DOCS/FILE.TXT`), который иначе не находится.
//!
//! Формат тела v2: `"PVSTORE2" | u32 dir_count | [u16 len, name]* | u32 file_count |
//! [u16 len, name, u64 len, data]*`. Формат v1 (`"PVSTORE1"`, только файлы) читается для
//! совместимости со старыми томами; запись всегда в v2.
//!
//! На томе: `u64 body_len | body`, дополненный нулями до целого числа секторов, с сектора 0.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::volume::{BlockBackend, EncryptedVolume};

const STORE_MAGIC_V1: [u8; 8] = *b"PVSTORE1";
const STORE_MAGIC_V2: [u8; 8] = *b"PVSTORE2";

/// Нормализовать путь: `\` → `/`, схлопнуть пустые сегменты, убрать `.`/крайние слэши.
pub fn normalize_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    out.join("/")
}

/// Ключ поиска: нормализованный путь в нижнем регистре.
fn key_of(path: &str) -> String {
    normalize_path(path).to_lowercase()
}

/// Родительский каталог пути (`""` для верхнего уровня).
pub fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    }
}

/// Последний компонент пути.
pub fn file_name_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Является ли `path` прямым потомком каталога `dir` (оба — в одном регистре).
fn is_direct_child(path: &str, dir: &str) -> bool {
    parent_of(path) == dir
}

/// Запись каталога при перечислении.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Имя (последний компонент) в исходном регистре, без пути.
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Файл: отображаемый путь (исходный регистр) + данные.
#[derive(Clone)]
struct FileRec {
    display: String,
    data: Vec<u8>,
}

/// Каталог файлов тома (полностью в памяти во время открытой сессии).
#[derive(Default, Clone)]
pub struct VaultStore {
    /// lowercase-путь → запись файла.
    files: BTreeMap<String, FileRec>,
    /// lowercase-путь → отображаемый путь каталога.
    dirs: BTreeMap<String, String>,
}

impl VaultStore {
    pub fn empty() -> Self {
        Self { files: BTreeMap::new(), dirs: BTreeMap::new() }
    }

    /// Плоский список `(путь, размер)` всех файлов — используется приложением.
    pub fn list(&self) -> Vec<(String, u64)> {
        self.files.values().map(|r| (r.display.clone(), r.data.len() as u64)).collect()
    }

    /// Все каталоги (отображаемые пути).
    pub fn dirs(&self) -> Vec<String> {
        self.dirs.values().cloned().collect()
    }

    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(&key_of(path)).map(|r| r.data.as_slice())
    }

    pub fn put(&mut self, path: String, data: Vec<u8>) {
        let display = normalize_path(&path);
        let k = display.to_lowercase();
        self.ensure_parents(&display);
        // Существующий файл сохраняет свой прежний регистр имени (как в Windows).
        let display = self.files.get(&k).map_or(display, |r| r.display.clone());
        self.files.insert(k, FileRec { display, data });
    }

    pub fn remove(&mut self, path: &str) -> bool {
        self.files.remove(&key_of(path)).is_some()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Суммарный размер данных всех файлов.
    pub fn total_bytes(&self) -> u64 {
        self.files.values().map(|r| r.data.len() as u64).sum()
    }

    // --- Каталоги ---

    pub fn is_dir(&self, path: &str) -> bool {
        let k = key_of(path);
        k.is_empty() || self.dirs.contains_key(&k)
    }

    pub fn is_file(&self, path: &str) -> bool {
        self.files.contains_key(&key_of(path))
    }

    /// Существует ли путь (файл или каталог).
    pub fn exists(&self, path: &str) -> bool {
        let k = key_of(path);
        k.is_empty() || self.dirs.contains_key(&k) || self.files.contains_key(&k)
    }

    /// Создать каталог (вместе с недостающими родителями).
    pub fn add_dir(&mut self, path: &str) {
        let display = normalize_path(path);
        if display.is_empty() {
            return;
        }
        self.ensure_parents(&display);
        self.dirs.entry(display.to_lowercase()).or_insert(display);
    }

    /// Удалить **пустой** каталог. Возвращает false, если он не пуст или не существует.
    pub fn remove_dir(&mut self, path: &str) -> bool {
        let k = key_of(path);
        if k.is_empty() || !self.dirs.contains_key(&k) {
            return false;
        }
        if !self.dir_is_empty(&k) {
            return false;
        }
        self.dirs.remove(&k).is_some()
    }

    pub fn dir_is_empty(&self, path: &str) -> bool {
        let k = key_of(path);
        !self.files.keys().any(|f| is_direct_child(f, &k))
            && !self.dirs.keys().any(|d| is_direct_child(d, &k))
    }

    /// Прямые потомки каталога (`""` — корень): сначала каталоги, затем файлы.
    pub fn children(&self, dir: &str) -> Vec<Entry> {
        let k = key_of(dir);
        let mut out: Vec<Entry> = Vec::new();
        for (lc, display) in &self.dirs {
            if is_direct_child(lc, &k) {
                out.push(Entry { name: file_name_of(display).to_string(), is_dir: true, size: 0 });
            }
        }
        for (lc, rec) in &self.files {
            if is_direct_child(lc, &k) {
                out.push(Entry {
                    name: file_name_of(&rec.display).to_string(),
                    is_dir: false,
                    size: rec.data.len() as u64,
                });
            }
        }
        out
    }

    /// Переименовать/переместить файл или каталог (вместе со всем содержимым).
    pub fn rename(&mut self, from: &str, to: &str) -> bool {
        let from_disp = normalize_path(from);
        let to_disp = normalize_path(to);
        let (fk, tk) = (from_disp.to_lowercase(), to_disp.to_lowercase());
        if fk.is_empty() || tk.is_empty() {
            return false;
        }
        // Нельзя переместить каталог внутрь самого себя.
        if tk.starts_with(&format!("{fk}/")) {
            return false;
        }

        if let Some(rec) = self.files.remove(&fk) {
            self.ensure_parents(&to_disp);
            self.files.insert(tk, FileRec { display: to_disp, data: rec.data });
            return true;
        }

        if let Some(src_display) = self.dirs.remove(&fk) {
            self.ensure_parents(&to_disp);
            self.dirs.insert(tk.clone(), to_disp.clone());

            let prefix = format!("{fk}/");
            let cut = src_display.len(); // исходный display — префикс display'ов потомков

            let moved_dirs: Vec<String> =
                self.dirs.keys().filter(|d| d.starts_with(&prefix)).cloned().collect();
            for d in moved_dirs {
                if let Some(disp) = self.dirs.remove(&d) {
                    let new_disp = format!("{to_disp}{}", &disp[cut..]);
                    self.dirs.insert(new_disp.to_lowercase(), new_disp);
                }
            }
            let moved_files: Vec<String> =
                self.files.keys().filter(|f| f.starts_with(&prefix)).cloned().collect();
            for f in moved_files {
                if let Some(rec) = self.files.remove(&f) {
                    let new_disp = format!("{to_disp}{}", &rec.display[cut..]);
                    self.files.insert(new_disp.to_lowercase(), FileRec { display: new_disp, data: rec.data });
                }
            }
            return true;
        }
        false
    }

    /// Завести все недостающие родительские каталоги пути.
    fn ensure_parents(&mut self, display_path: &str) {
        let mut cur = parent_of(display_path);
        while !cur.is_empty() {
            self.dirs.entry(cur.to_lowercase()).or_insert_with(|| cur.to_string());
            cur = parent_of(cur);
        }
    }

    // --- Сериализация ---

    fn serialize(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&STORE_MAGIC_V2);
        b.extend_from_slice(&(self.dirs.len() as u32).to_le_bytes());
        for d in self.dirs.values() {
            let nb = d.as_bytes();
            b.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            b.extend_from_slice(nb);
        }
        b.extend_from_slice(&(self.files.len() as u32).to_le_bytes());
        for rec in self.files.values() {
            let nb = rec.display.as_bytes();
            b.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            b.extend_from_slice(nb);
            b.extend_from_slice(&(rec.data.len() as u64).to_le_bytes());
            b.extend_from_slice(&rec.data);
        }
        b
    }

    fn deserialize(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { b: bytes, p: 0 };
        let magic = r.take(8)?;
        let v2 = if magic == STORE_MAGIC_V2 {
            true
        } else if magic == STORE_MAGIC_V1 {
            false
        } else {
            return Err(Error::MalformedHeader("store magic"));
        };

        let mut store = Self::empty();

        if v2 {
            let dir_count = r.u32()?;
            for _ in 0..dir_count {
                let nlen = r.u16()? as usize;
                let name = core::str::from_utf8(r.take(nlen)?)
                    .map_err(|_| Error::MalformedHeader("store dir utf8"))?;
                store.add_dir(name);
            }
        }

        let count = r.u32()?;
        for _ in 0..count {
            let nlen = r.u16()? as usize;
            let name = core::str::from_utf8(r.take(nlen)?)
                .map_err(|_| Error::MalformedHeader("store name utf8"))?
                .to_owned();
            let dlen = r.u64()? as usize;
            let data = r.take(dlen)?.to_vec();
            store.put(name, data); // put() сам заведёт родительские каталоги
        }
        Ok(store)
    }

    /// Записать каталог в том (с сектора 0). Ошибка, если содержимое не помещается.
    pub fn save<B: BlockBackend>(&self, vol: &mut EncryptedVolume<B>) -> Result<()> {
        let body = self.serialize();
        let ss = vol.sector_size();
        let total = 8usize.checked_add(body.len()).ok_or(Error::Invalid("store too large"))?;
        let needed = total.div_ceil(ss);
        let cap = (vol.sector_count() as usize).saturating_mul(ss);
        if total > cap {
            return Err(Error::Invalid("vault too small for content"));
        }

        let mut buf = Vec::with_capacity(needed * ss);
        buf.extend_from_slice(&(body.len() as u64).to_le_bytes());
        buf.extend_from_slice(&body);
        buf.resize(needed * ss, 0);

        for i in 0..needed {
            let s = i * ss;
            vol.write_plain_sector(i as u64, &buf[s..s + ss])?;
        }
        Ok(())
    }

    /// Прочитать каталог из тома. На свежем (нулевом) томе вернёт ошибку формата.
    pub fn load<B: BlockBackend>(vol: &EncryptedVolume<B>) -> Result<Self> {
        let ss = vol.sector_size();
        let mut first = vec![0u8; ss];
        vol.read_plain_sector(0, &mut first)?;

        let body_len = u64::from_le_bytes(first[0..8].try_into().unwrap()) as usize;
        let total = 8usize.saturating_add(body_len);
        let cap = (vol.sector_count() as usize).saturating_mul(ss);
        if total > cap {
            return Err(Error::MalformedHeader("store length out of range"));
        }
        let needed = total.div_ceil(ss);

        let mut buf = Vec::with_capacity(needed * ss);
        buf.extend_from_slice(&first);
        let mut sector = vec![0u8; ss];
        for i in 1..needed {
            vol.read_plain_sector(i as u64, &mut sector)?;
            buf.extend_from_slice(&sector);
        }
        Self::deserialize(&buf[8..8 + body_len])
    }
}

/// Курсор чтения с проверкой границ.
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or(Error::MalformedHeader("store overflow"))?;
        if end > self.b.len() {
            return Err(Error::MalformedHeader("store truncated"));
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::InMemoryBackend;

    fn key(seed: u8) -> [u8; 64] {
        let mut k = [0u8; 64];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(17).wrapping_add(3);
        }
        k
    }

    fn vol(seed: u8) -> EncryptedVolume<InMemoryBackend> {
        EncryptedVolume::new(InMemoryBackend::new(512, 128), &key(seed)).unwrap()
    }

    #[test]
    fn empty_store_roundtrip() {
        let mut v = vol(1);
        VaultStore::empty().save(&mut v).unwrap();
        assert!(VaultStore::load(&v).unwrap().is_empty());
    }

    #[test]
    fn put_save_reload() {
        let mut v = vol(2);
        let mut store = VaultStore::empty();
        store.put("a.txt".into(), b"hello".to_vec());
        store.put("dir/b.bin".into(), vec![7u8; 1000]);
        store.save(&mut v).unwrap();

        let loaded = VaultStore::load(&v).unwrap();
        assert_eq!(loaded.get("a.txt"), Some(&b"hello"[..]));
        assert_eq!(loaded.get("dir/b.bin").unwrap().len(), 1000);
        assert!(loaded.is_dir("dir"));
    }

    #[test]
    fn lookups_are_case_insensitive_but_case_preserving() {
        let mut store = VaultStore::empty();
        store.put("Docs/Report.TXT".into(), b"x".to_vec());

        // Ядро Windows шлёт путь в верхнем регистре — обязан находиться.
        assert_eq!(store.get("DOCS/REPORT.TXT"), Some(&b"x"[..]));
        assert!(store.is_file("docs/report.txt"));
        assert!(store.is_dir("DOCS"));

        // Отображаемый регистр сохраняется.
        let names: Vec<String> = store.list().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["Docs/Report.TXT".to_string()]);
        assert_eq!(store.children("")[0].name, "Docs");
    }

    #[test]
    fn rename_accepts_uppercased_source() {
        // Ровно тот случай, что ломал переименование на смонтированном диске.
        let mut store = VaultStore::empty();
        store.put("Copied/one.txt".into(), b"1".to_vec());
        assert!(store.rename("COPIED/ONE.TXT", "Copied/renamed.txt"));
        assert_eq!(store.get("Copied/renamed.txt"), Some(&b"1"[..]));
        assert!(!store.exists("Copied/one.txt"));
    }

    #[test]
    fn empty_dirs_survive_roundtrip() {
        let mut v = vol(3);
        let mut store = VaultStore::empty();
        store.add_dir("photos/2026/spring");
        store.save(&mut v).unwrap();

        let loaded = VaultStore::load(&v).unwrap();
        assert!(loaded.is_dir("photos"));
        assert!(loaded.is_dir("photos/2026"));
        assert!(loaded.is_dir("photos/2026/spring"));
        assert!(loaded.dir_is_empty("photos/2026/spring"));
    }

    #[test]
    fn children_lists_immediate_entries_only() {
        let mut store = VaultStore::empty();
        store.put("top.txt".into(), b"x".to_vec());
        store.put("d/inner.txt".into(), b"y".to_vec());
        store.put("d/sub/deep.txt".into(), b"z".to_vec());

        let root = store.children("");
        assert!(root.iter().any(|e| e.name == "top.txt" && !e.is_dir));
        assert!(root.iter().any(|e| e.name == "d" && e.is_dir));
        assert_eq!(root.len(), 2, "корень не должен показывать вложенное");

        let d = store.children("d");
        assert!(d.iter().any(|e| e.name == "inner.txt" && !e.is_dir));
        assert!(d.iter().any(|e| e.name == "sub" && e.is_dir));
        assert_eq!(d.len(), 2);
    }

    #[test]
    fn remove_dir_requires_empty() {
        let mut store = VaultStore::empty();
        store.put("d/f.txt".into(), b"x".to_vec());
        assert!(!store.remove_dir("d"), "непустой каталог не удаляется");
        assert!(store.remove("d/f.txt"));
        assert!(store.remove_dir("d"));
        assert!(!store.is_dir("d"));
    }

    #[test]
    fn rename_moves_directory_subtree() {
        let mut store = VaultStore::empty();
        store.put("old/a.txt".into(), b"1".to_vec());
        store.put("old/sub/b.txt".into(), b"2".to_vec());

        assert!(store.rename("old", "new"));
        assert_eq!(store.get("new/a.txt"), Some(&b"1"[..]));
        assert_eq!(store.get("new/sub/b.txt"), Some(&b"2"[..]));
        assert!(store.is_dir("new/sub"));
        assert!(!store.exists("old"));
        assert!(!store.rename("new", "new/inner"), "нельзя внутрь себя");
    }

    #[test]
    fn backslashes_normalize_to_forward_slashes() {
        let mut store = VaultStore::empty();
        store.put("a\\b\\c.txt".into(), b"x".to_vec());
        assert_eq!(store.get("a/b/c.txt"), Some(&b"x"[..]));
        assert!(store.is_dir("a/b"));
    }

    #[test]
    fn reads_legacy_v1_store() {
        let mut body = Vec::new();
        body.extend_from_slice(&STORE_MAGIC_V1);
        body.extend_from_slice(&1u32.to_le_bytes());
        let name = b"legacy/file.txt";
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(name);
        body.extend_from_slice(&3u64.to_le_bytes());
        body.extend_from_slice(b"abc");

        let store = VaultStore::deserialize(&body).unwrap();
        assert_eq!(store.get("legacy/file.txt"), Some(&b"abc"[..]));
        assert!(store.is_dir("legacy"), "родитель восстановлен из пути");
    }

    #[test]
    fn too_small_vault_errors() {
        let mut small = EncryptedVolume::new(InMemoryBackend::new(512, 2), &key(9)).unwrap();
        let mut store = VaultStore::empty();
        store.put("big".into(), vec![0u8; 5000]);
        assert!(store.save(&mut small).is_err());
    }

    #[test]
    fn load_on_fresh_volume_fails_cleanly() {
        let v = vol(8);
        assert!(VaultStore::load(&v).is_err());
    }
}
