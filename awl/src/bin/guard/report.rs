use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

pub(crate) fn emit(line: &[u8]) -> io::Result<()> {
    let fd = io::stdout().as_fd().try_clone_to_owned()?;
    let mut output = File::from(fd);
    output.write_all(line)?;
    output.flush()
}
