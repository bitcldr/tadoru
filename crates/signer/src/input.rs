//! A bounded read of an input that can hold a private key.

use std::io;

use zeroize::Zeroizing;

/// What `from` gives up to its end, and at most `most` + 1 octets, so the caller sees an input that
/// is too long. The one buffer has its whole length before the first octet arrives, and is wiped at
/// its drop.
///
/// The error is the kind alone. An error of a reader can carry any text.
pub(crate) fn read(
    from: &mut dyn io::Read,
    most: usize,
) -> Result<Zeroizing<Vec<u8>>, io::ErrorKind> {
    let mut octets = Zeroizing::new(vec![0; most + 1]);
    let mut length = 0;
    while length < octets.len() {
        match from.read(&mut octets[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.kind()),
        }
    }
    octets.truncate(length);
    Ok(octets)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Gives one octet for each call, and is interrupted before each one.
    struct Slow {
        left: usize,
        interrupted: bool,
    }

    impl io::Read for Slow {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.left == 0 {
                return Ok(0);
            }
            self.left -= 1;
            into[0] = b'x';
            Ok(1)
        }
    }

    fn slow(left: usize) -> Slow {
        Slow {
            left,
            interrupted: false,
        }
    }

    /// Break: trust one call of `read`.
    #[test]
    fn a_reader_that_gives_little_is_read_to_its_end() {
        assert_eq!(*read(&mut slow(5), 8).unwrap(), b"xxxxx");
    }

    /// A reader with no end stops one octet past the bound, in the first buffer. Break:
    /// `read_to_end`.
    #[test]
    fn a_reader_with_no_end_stops_one_octet_past_the_bound() {
        let octets = read(&mut slow(usize::MAX), 8).unwrap();
        assert_eq!((octets.len(), octets.capacity()), (9, 9));
    }

    /// Break: take what came before the error.
    #[test]
    fn a_reader_that_fails_halfway_gives_the_kind_alone() {
        struct Fails(bool);
        impl io::Read for Fails {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "sentinel"));
                }
                into[0] = b'x';
                Ok(1)
            }
        }
        assert_eq!(read(&mut Fails(false), 8), Err(io::ErrorKind::TimedOut));
    }
}
