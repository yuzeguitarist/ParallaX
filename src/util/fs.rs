use std::{fs, io, path::Path};

pub(crate) fn open_file_for_reading(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO can block during open, before we get to check its type.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    options.open(path)
}

pub(crate) fn require_regular_file(metadata: &fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "expected a regular file",
    ))
}

pub(crate) fn open_regular_file(path: &Path) -> io::Result<fs::File> {
    let file = open_file_for_reading(path)?;
    require_regular_file(&file.metadata()?)?;
    Ok(file)
}
