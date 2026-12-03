fn main() {
    // WinFSP поддерживает только delay-load; эмитим нужные флаги линковки.
    #[cfg(feature = "winfsp")]
    winfsp::build::winfsp_link_delayload();
}
