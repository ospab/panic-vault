fn main() {
    // WinFSP поддерживает только delay-load; эмитим нужные флаги линковки.
    winfsp::build::winfsp_link_delayload();
}
