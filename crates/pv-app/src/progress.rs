//! Прогресс долгих операций → событие `progress` во фронтенд.
//!
//! Полоса привязана к реальной работе: байтам, записанным при разметке и копировании, или к
//! номеру шага многошаговой операции (подключение диска). Шаг без измеримого объёма
//! (Argon2id) передаётся с `total = 0` — фронтенд показывает его без процентов.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Payload {
    /// Ключ этапа для перевода (`progress.<stage>` во фронтенде).
    pub stage: String,
    /// Номер шага (с 1) и число шагов; 0 — операция без шагов.
    pub step: u32,
    pub steps: u32,
    /// Сделано / всего в байтах; total = 0 — объём неизмерим.
    pub done: u64,
    pub total: u64,
    /// Текущий файл (копирование).
    pub item: String,
}

pub struct Progress {
    app: AppHandle,
    p: Payload,
    last: Instant,
}

const EVERY: Duration = Duration::from_millis(100);

/// Сколько долгих операций идёт сейчас и что сообщила последняя. Пока счётчик не ноль,
/// окно не закрывается без подтверждения (см. `run`).
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static LAST: Mutex<Option<Payload>> = Mutex::new(None);

/// Идёт ли сейчас долгая операция; если да — её последний этап.
pub fn active() -> Option<Payload> {
    if ACTIVE.load(Ordering::SeqCst) == 0 {
        return None;
    }
    Some(LAST.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or_default())
}

impl Progress {
    /// Начать операцию. Пока объект жив, операция считается активной.
    pub fn new(app: &AppHandle, steps: u32) -> Self {
        ACTIVE.fetch_add(1, Ordering::SeqCst);
        Progress { app: app.clone(), p: Payload { steps, ..Default::default() }, last: Instant::now() - EVERY }
    }

    fn emit(&mut self) {
        self.last = Instant::now();
        *LAST.lock().unwrap_or_else(|p| p.into_inner()) = Some(self.p.clone());
        let _ = self.app.emit("progress", self.p.clone());
    }

    /// Новый этап: сбрасывает счётчик байтов и сразу сообщает фронтенду.
    pub fn stage(&mut self, stage: &str, total: u64) {
        if self.p.steps > 0 {
            self.p.step = (self.p.step + 1).min(self.p.steps);
        }
        self.p.stage = stage.into();
        self.p.done = 0;
        self.p.total = total;
        self.p.item.clear();
        self.emit();
    }

    pub fn set(&mut self, done: u64, total: u64) {
        self.p.done = done;
        self.p.total = total;
        if self.last.elapsed() >= EVERY || done >= total {
            self.emit();
        }
    }

    pub fn add(&mut self, n: u64) {
        self.set(self.p.done + n, self.p.total);
    }

    pub fn item(&mut self, name: &str) {
        self.p.item = name.into();
        if self.last.elapsed() >= EVERY {
            self.emit();
        }
    }

    /// Прогресс от elevated-хелпера (уже готовый payload).
    pub fn relay(&mut self, v: &serde_json::Value) {
        if let Ok(p) = serde_json::from_value::<Payload>(v.clone()) {
            self.p = p;
            self.emit();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if ACTIVE.fetch_sub(1, Ordering::SeqCst) == 1 {
            *LAST.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
    }
}

/// Читатель, сообщающий о прочитанных байтах.
pub struct CountRead<'a, R> {
    pub inner: R,
    pub progress: &'a mut Progress,
}

impl<R: Read> Read for CountRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.add(n as u64);
        Ok(n)
    }
}

/// Писатель, сообщающий о записанных байтах.
pub struct CountWrite<'a, W> {
    pub inner: W,
    pub progress: &'a mut Progress,
}

impl<W: Write> Write for CountWrite<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.progress.add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
