//! Katalog pliku tokenu strażnika (M9 planu K17). Wolumen tokenu to emptyDir w pamięci z korzeniem
//! w trybie 0777, a strażnik zapisuje token tylko do katalogu swojego użytkownika, do którego nikt
//! inny nie pisze (`aura_guard`, L4 przeglądu kodu S3). Ten katalog, podkatalog wolumenu, zakłada
//! nadzorca przed startem dzieci z prawem odczytu dla usługi, która czyta z niego token.
//!
//! Korzeń wolumenu jest zapisywalny dla każdego, więc po restarcie kontenera katalog mógł zostać
//! podmieniony albo przeniesiony, także na dowiązanie. Nadzorca otwiera korzeń wolumenu i w nim
//! katalog, oba bez podążania za dowiązaniem, i sprawdza na deskryptorze katalogu, że należy do
//! jego użytkownika; tylko taki dostaje tryb na nowo. Każdy inny to nazwana odmowa startu, a nie
//! zmiana cudzego. Token poprzedniego startu (i plik tymczasowy jego zapisu) nadzorca usuwa:
//! restart, który ma odciąć wyciekły token, nie może go zostawić usłudze do czasu, aż nowy
//! strażnik zapisze swój.

use std::ffi::OsString;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use thiserror::Error;

/// Tryb katalogu tokenu: zapis tylko dla strażnika, odczyt i przejście dla usługi.
pub const MODE: u32 = 0o755;

/// [`MODE`] w postaci rustix (szerokość trybu zależy od systemu).
fn dir_mode() -> Mode {
    Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH
}

/// Odmowa katalogu pliku tokenu; zawsze nazywa katalog albo plik.
#[derive(Debug, Error)]
pub enum TokenDirError {
    #[error("the token file {0} is not an absolute path of plain names in a directory of a volume")]
    Path(PathBuf),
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
    #[error("the token of a former start {file} stays: {source}")]
    Stale {
        file: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Zakłada katalog pliku tokenu `token_file` w trybie [`MODE`], jeśli go nie ma, a gdy jest,
/// przyjmuje go tylko jako katalog użytkownika komórki, ustawia mu [`MODE`] na nowo i usuwa z niego
/// token poprzedniego startu. `token_file` to ścieżka bezwzględna z samych nazw; rodzic katalogu
/// (korzeń wolumenu) musi już być.
pub fn prepare(token_file: &Path) -> Result<(), TokenDirError> {
    let refused = || TokenDirError::Path(token_file.to_owned());
    let mut components = token_file.components();
    if components.next() != Some(Component::RootDir)
        || !components.all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(refused());
    }
    let (Some(file), Some(dir)) = (token_file.file_name(), token_file.parent()) else {
        return Err(refused());
    };
    let (Some(name), Some(volume)) = (dir.file_name(), dir.parent()) else {
        return Err(refused());
    };
    let io = |source: rustix::io::Errno| TokenDirError::Io {
        dir: dir.to_owned(),
        source: source.into(),
    };
    let not_a_directory = |error| match error {
        // Dowiązanie z NOFOLLOW to ELOOP, coś innego niż katalog z DIRECTORY to ENOTDIR.
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            TokenDirError::NotADirectory(dir.to_owned())
        }
        error => io(error),
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

    // Korzeń wolumenu raz, bez dowiązania na końcu; katalog już tylko względem niego, jedną nazwą.
    let volume: OwnedFd =
        rustix::fs::openat(CWD, volume, flags, Mode::empty()).map_err(|error| {
            TokenDirError::Io {
                dir: volume.to_owned(),
                source: error.into(),
            }
        })?;
    match rustix::fs::mkdirat(&volume, name, dir_mode()) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(io(error)),
    }
    let opened: OwnedFd =
        rustix::fs::openat(&volume, name, flags, Mode::empty()).map_err(not_a_directory)?;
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

    // Token i plik tymczasowy jego zapisu (`.<nazwa>.new`, korea::caller::GuardToken::write).
    // unlinkat bez AT_REMOVEDIR usuwa samo dowiązanie, a katalog w miejscu pliku odmawia.
    let mut next = OsString::from(".");
    next.push(file);
    next.push(".new");
    for stale in [file.to_owned(), next] {
        match rustix::fs::unlinkat(&opened, &stale, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(TokenDirError::Stale {
                    file: dir.join(&stale),
                    source: error.into(),
                });
            }
        }
    }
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

    /// Zwykły restart kontenera: katalog z poprzedniego startu zostaje, dostaje tryb na nowo i traci
    /// token poprzedniego startu i plik tymczasowy jego zapisu; dowiązanie w miejscu tokenu znika
    /// samo, a jego cel zostaje.
    #[test]
    fn a_former_start_leaves_its_directory_with_the_mode_again_and_no_token() {
        let volume = volume();
        let dir = volume.path().join("guard");
        let token = dir.join("token");
        prepare(&token).unwrap();
        std::fs::write(&token, "old").unwrap();
        std::fs::write(dir.join(".token.new"), "half").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2777)).unwrap();

        prepare(&token).unwrap();
        assert_eq!(mode(&dir), MODE);
        assert!(!token.exists() && !dir.join(".token.new").exists());

        let target = volume.path().join("kept");
        std::fs::write(&target, "kept").unwrap();
        std::os::unix::fs::symlink(&target, &token).unwrap();
        prepare(&token).unwrap();
        assert!(std::fs::symlink_metadata(&token).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
    }

    /// Katalog w miejscu tokenu: odmowa, która nazywa plik.
    #[test]
    fn a_directory_in_place_of_the_token_is_refused() {
        let volume = volume();
        let token = volume.path().join("guard/token");
        prepare(&token).unwrap();
        std::fs::create_dir(&token).unwrap();
        let error = prepare(&token).unwrap_err();
        assert!(matches!(error, TokenDirError::Stale { .. }), "{error}");
        assert!(error.to_string().contains("guard/token"), "{error}");
    }

    /// Katalog podmieniony na dowiązanie do innego katalogu: odmowa, a cel dowiązania bez zmian.
    #[test]
    fn a_link_in_place_of_the_directory_is_refused_and_its_target_left_alone() {
        let volume = volume();
        let target = volume.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("token"), "theirs").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, volume.path().join("guard")).unwrap();

        let error = prepare(&volume.path().join("guard/token")).unwrap_err();
        assert!(matches!(error, TokenDirError::NotADirectory(_)), "{error}");
        assert!(error.to_string().contains("guard"), "{error}");
        assert_eq!(mode(&target), 0o700);
        assert_eq!(
            std::fs::read_to_string(target.join("token")).unwrap(),
            "theirs"
        );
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
    /// i token bez zmian. Root (klasa poufna) podmienia katalog na katalog użytkownika 65534; bez
    /// roota cudzy katalog to `/usr` roota.
    #[test]
    fn a_directory_of_another_user_is_refused() {
        let volume = volume();
        let (dir, owner) = if rustix::process::geteuid().is_root() {
            let dir = volume.path().join("guard");
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("token"), "theirs").unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            std::os::unix::fs::chown(&dir, Some(65534), Some(65534)).unwrap();
            (dir, 65534)
        } else {
            (PathBuf::from("/usr"), 0)
        };
        let before = mode(&dir);
        let error = prepare(&dir.join("token")).unwrap_err();
        assert!(
            matches!(error, TokenDirError::Owner { owner: found, .. } if found == owner),
            "{error}"
        );
        assert!(error.to_string().contains(dir.to_str().unwrap()), "{error}");
        assert_eq!(mode(&dir), before);
        if owner != 0 {
            assert_eq!(
                std::fs::read_to_string(dir.join("token")).unwrap(),
                "theirs"
            );
        }
    }

    /// Ścieżka względna, z `..` albo bez katalogu w wolumenie: odmowa przed dotknięciem czegokolwiek;
    /// brak korzenia wolumenu: odmowa, która go nazywa.
    #[test]
    fn a_token_file_off_a_plain_absolute_path_and_a_missing_volume_are_refused() {
        let volume = volume();
        for path in [
            PathBuf::from("token"),
            PathBuf::from("guard/token"),
            PathBuf::from("/token"),
            volume.path().join("guard/../token"),
        ] {
            assert!(
                matches!(prepare(&path), Err(TokenDirError::Path(_))),
                "{}",
                path.display()
            );
        }
        let error = prepare(&volume.path().join("absent/guard/token")).unwrap_err();
        assert!(matches!(error, TokenDirError::Io { .. }), "{error}");
        assert!(error.to_string().contains("absent"), "{error}");
    }
}
