//! Katalog pliku tokenu strażnika (M9 planu K17). Wolumen tokenu to emptyDir w pamięci z korzeniem
//! w trybie 0777, a strażnik zapisuje token tylko do katalogu swojego użytkownika, do którego nikt
//! inny nie pisze (`aura_guard`, L4 przeglądu kodu S3). Ten katalog, podkatalog wolumenu, zakłada
//! nadzorca przed startem dzieci z prawem odczytu dla usługi, która czyta z niego token.
//!
//! Korzeń wolumenu jest zapisywalny dla każdego, więc po restarcie kontenera katalog mógł zostać
//! podmieniony albo przeniesiony, także na dowiązanie. Nadzorca otwiera go bez podążania za
//! dowiązaniem i sprawdza na tym samym deskryptorze, że to katalog jego użytkownika; tylko taki
//! dostaje tryb na nowo. Każdy inny to nazwana odmowa startu, a nie zmiana cudzego.

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode, OFlags};
use thiserror::Error;

/// Tryb katalogu tokenu: zapis tylko dla strażnika, odczyt i przejście dla usługi.
pub const MODE: u32 = 0o755;

/// [`MODE`] w postaci rustix (szerokość trybu zależy od systemu).
fn dir_mode() -> Mode {
    Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH
}

/// Odmowa katalogu pliku tokenu; zawsze nazywa katalog.
#[derive(Debug, Error)]
pub enum TokenDirError {
    #[error("the token file {0} has no directory")]
    NoDirectory(PathBuf),
    #[error("the directory {0} of the token file is a link or not a directory")]
    NotADirectory(PathBuf),
    #[error(
        "the directory {dir} of the token file belongs to user {owner}, not to the cell ({cell})"
    )]
    Owner { dir: PathBuf, owner: u32, cell: u32 },
    #[error("the directory {dir} of the token file: {source}")]
    Io {
        dir: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Zakłada katalog pliku tokenu `token_file` w trybie [`MODE`], jeśli go nie ma, a gdy jest,
/// przyjmuje go tylko jako katalog użytkownika komórki i ustawia mu [`MODE`] na nowo. Rodzic
/// katalogu (korzeń wolumenu) musi już być.
pub fn prepare(token_file: &Path) -> Result<(), TokenDirError> {
    let dir = token_file
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| TokenDirError::NoDirectory(token_file.to_owned()))?;
    let io = |source: rustix::io::Errno| TokenDirError::Io {
        dir: dir.to_owned(),
        source: source.into(),
    };

    match rustix::fs::mkdirat(CWD, dir, dir_mode()) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(io(error)),
    }
    let opened: OwnedFd = rustix::fs::openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| match error {
        // Dowiązanie z NOFOLLOW to ELOOP, coś innego niż katalog z DIRECTORY to ENOTDIR.
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            TokenDirError::NotADirectory(dir.to_owned())
        }
        error => io(error),
    })?;
    let stat = rustix::fs::fstat(&opened).map_err(io)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(TokenDirError::NotADirectory(dir.to_owned()));
    }
    let cell = rustix::process::geteuid().as_raw();
    if stat.st_uid != cell {
        return Err(TokenDirError::Owner {
            dir: dir.to_owned(),
            owner: stat.st_uid,
            cell,
        });
    }
    rustix::fs::fchmod(&opened, dir_mode()).map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    /// Korzeń wolumenu jak emptyDir: tryb 0777.
    fn volume() -> tempfile::TempDir {
        let volume = tempfile::tempdir().unwrap();
        std::fs::set_permissions(volume.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        volume
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn a_missing_directory_is_made_for_the_guard_and_readable_by_the_service() {
        let volume = volume();
        prepare(&volume.path().join("guard/token")).unwrap();
        assert_eq!(mode(&volume.path().join("guard")), MODE);
    }

    /// Zwykły restart kontenera: katalog z poprzedniego startu zostaje i dostaje tryb na nowo.
    #[test]
    fn the_directory_of_a_former_start_gets_its_mode_again() {
        let volume = volume();
        let dir = volume.path().join("guard");
        prepare(&dir.join("token")).unwrap();
        std::fs::write(dir.join("token"), "old").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        prepare(&dir.join("token")).unwrap();
        assert_eq!(mode(&dir), MODE);
        assert_eq!(std::fs::read_to_string(dir.join("token")).unwrap(), "old");
    }

    /// Katalog podmieniony na dowiązanie do innego katalogu: odmowa, a cel dowiązania bez zmian.
    #[test]
    fn a_link_in_place_of_the_directory_is_refused_and_its_target_left_alone() {
        let volume = volume();
        let target = volume.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, volume.path().join("guard")).unwrap();

        let error = prepare(&volume.path().join("guard/token")).unwrap_err();
        assert!(matches!(error, TokenDirError::NotADirectory(_)), "{error}");
        assert!(error.to_string().contains("guard"), "{error}");
        assert_eq!(mode(&target), 0o700);
    }

    /// Plik w miejscu katalogu: odmowa.
    #[test]
    fn a_file_in_place_of_the_directory_is_refused() {
        let volume = volume();
        std::fs::write(volume.path().join("guard"), "").unwrap();
        let error = prepare(&volume.path().join("guard/token")).unwrap_err();
        assert!(matches!(error, TokenDirError::NotADirectory(_)), "{error}");
    }

    /// Katalog innego użytkownika w miejscu katalogu: odmowa, która nazywa właściciela, a tryb
    /// bez zmian. Cudzy katalog to `/usr` roota (test nie może zakładać cudzych katalogów);
    /// jako root test nie ma cudzego katalogu, więc go pomija.
    #[test]
    fn a_directory_of_another_user_is_refused() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let dir = Path::new("/usr");
        let before = mode(dir);
        let error = prepare(&dir.join("token")).unwrap_err();
        assert!(
            matches!(error, TokenDirError::Owner { owner: 0, .. }),
            "{error}"
        );
        assert!(error.to_string().contains("/usr"), "{error}");
        assert_eq!(mode(dir), before);
    }

    #[test]
    fn a_token_file_without_a_directory_and_a_missing_volume_are_refused() {
        assert!(matches!(
            prepare(Path::new("token")),
            Err(TokenDirError::NoDirectory(_))
        ));
        let volume = volume();
        let error = prepare(&volume.path().join("absent/guard/token")).unwrap_err();
        assert!(matches!(error, TokenDirError::Io { .. }), "{error}");
        assert!(error.to_string().contains("absent/guard"), "{error}");
    }
}
