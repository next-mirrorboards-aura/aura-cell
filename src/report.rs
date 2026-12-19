//! Źródło raportu atestacji: configfs-tsm jądra gościa albo raport dev.
//!
//! configfs-tsm (`/sys/kernel/config/tsm/report`, jądro ≥ 6.7) daje raport SEV-SNP i TDX tym
//! samym interfejsem plików: wpis to katalog założony przez `mkdir`, z atrybutami, które jądro
//! zakłada samo. Komórka zapisuje 64 bajty `report_data` do `inblob`, czyta raport z `outblob`
//! i dane pomocnicze z `auxblob` (np. certyfikaty SNP), a na końcu usuwa wpis. Nie używa ioctl
//! ani urządzeń `/dev` (AF-Q225).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use thiserror::Error;

/// Katalog raportów configfs-tsm w gościu.
pub const TSM_REPORT: &str = "/sys/kernel/config/tsm/report";

/// Miejsce montowania configfs.
pub const CONFIGFS: &str = "/sys/kernel/config";

/// Początek raportu dev; po nim 64 bajty `report_data`.
pub const DEV_MAGIC: [u8; 4] = *b"DEV\0";

/// Platforma raportu, jak ją podaje pole `tee_platform`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Snp,
    Tdx,
    Dev,
}

impl Platform {
    pub fn name(self) -> &'static str {
        match self {
            Platform::Snp => "snp",
            Platform::Tdx => "tdx",
            Platform::Dev => "dev",
        }
    }

    /// Platforma dostawcy configfs-tsm z atrybutu `provider`; innych dostawców komórka nie zna.
    fn of_provider(provider: &str) -> Option<Platform> {
        match provider {
            "sev_guest" => Some(Platform::Snp),
            "tdx_guest" => Some(Platform::Tdx),
            _ => None,
        }
    }
}

/// Raport z danymi pomocniczymi (`auxblob`, pusty, gdy dostawca ich nie ma).
#[derive(Debug, PartialEq, Eq)]
pub struct Evidence {
    pub report: Vec<u8>,
    pub auxblob: Vec<u8>,
}

/// Błąd raportu configfs-tsm.
#[derive(Debug, Error)]
pub enum TsmError {
    #[error(
        "configfs-tsm is not at {0}: the guest kernel (6.7 or later) has no TSM, or configfs is not mounted in the container (the operator sets AURA_CELL_MOUNT_CONFIGFS=1 with CAP_SYS_ADMIN for that)"
    )]
    Missing(PathBuf),
    #[error("mount configfs on {CONFIGFS}: {0}")]
    Mount(io::Error),
    #[error("{step} {path}: {source}")]
    Io {
        step: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("the TSM provider {0:?} is neither sev_guest nor tdx_guest")]
    Provider(String),
    #[error("the TSM provider changed from {was:?} to {now:?}")]
    ProviderChanged { was: String, now: String },
    #[error("the generation of the report entry is {0:?}, not a number")]
    Generation(String),
    #[error("the report entry was written {0} times, not once: another writer raced this one")]
    Conflict(u64),
    #[error("the TSM gave an empty report")]
    Empty,
}

/// Operacje na plikach configfs; w programie [`System`], w testach atrapa jądra.
pub trait Configfs: Send + Sync {
    fn exists(&self, dir: &Path) -> bool;
    fn mkdir(&self, dir: &Path) -> io::Result<()>;
    fn rmdir(&self, dir: &Path) -> io::Result<()>;
    fn read(&self, file: &Path) -> io::Result<Vec<u8>>;
    fn write(&self, file: &Path, data: &[u8]) -> io::Result<()>;
}

/// configfs systemu.
#[derive(Debug)]
pub struct System;

impl Configfs for System {
    fn exists(&self, dir: &Path) -> bool {
        dir.is_dir()
    }

    fn mkdir(&self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir(dir)
    }

    fn rmdir(&self, dir: &Path) -> io::Result<()> {
        std::fs::remove_dir(dir)
    }

    fn read(&self, file: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(file)
    }

    fn write(&self, file: &Path, data: &[u8]) -> io::Result<()> {
        use std::io::Write;

        // Atrybut już istnieje: bez tworzenia i przycinania, jeden zapis całego bloku.
        std::fs::OpenOptions::new()
            .write(true)
            .open(file)?
            .write_all(data)
    }
}

/// Raporty configfs-tsm.
pub struct Tsm {
    fs: Box<dyn Configfs>,
    base: PathBuf,
    provider: String,
    platform: Platform,
    /// Numer następnego wpisu; zamek szereguje też raporty, żeby nie pytać PSP równolegle.
    next: Mutex<u64>,
}

impl std::fmt::Debug for Tsm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tsm")
            .field("base", &self.base)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl Tsm {
    /// Otwiera configfs-tsm w `base`: zakłada wpis próbny, żeby poznać dostawcę.
    pub fn open(fs: Box<dyn Configfs>, base: &Path) -> Result<Tsm, TsmError> {
        if !fs.exists(base) {
            return Err(TsmError::Missing(base.to_owned()));
        }

        let mut tsm = Tsm {
            fs,
            base: base.to_owned(),
            provider: String::new(),
            platform: Platform::Snp,
            next: Mutex::new(0),
        };

        let provider = tsm.with_entry(|tsm, dir| tsm.attribute(dir, "provider"))?;
        tsm.platform =
            Platform::of_provider(&provider).ok_or_else(|| TsmError::Provider(provider.clone()))?;
        tsm.provider = provider;

        Ok(tsm)
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// Raport z `report_data` w nowym wpisie: dostawca bez zmian, jeden zapis `inblob`,
    /// a numer zapisów (`generation`) po nim i po odczycie raportu równy 1, czyli nikt inny nie
    /// pisał do wpisu w tym czasie.
    pub fn quote(&self, report_data: &[u8; 64]) -> Result<Evidence, TsmError> {
        self.with_entry(|tsm, dir| {
            let provider = tsm.attribute(dir, "provider")?;
            if provider != tsm.provider {
                return Err(TsmError::ProviderChanged {
                    was: tsm.provider.clone(),
                    now: provider,
                });
            }

            let inblob = dir.join("inblob");
            tsm.fs
                .write(&inblob, report_data)
                .map_err(|source| TsmError::Io {
                    step: "write",
                    path: inblob,
                    source,
                })?;
            tsm.written_once(dir)?;

            let report = tsm.read(&dir.join("outblob"))?;
            if report.is_empty() {
                return Err(TsmError::Empty);
            }

            let auxblob = match tsm.read(&dir.join("auxblob")) {
                Err(TsmError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                    Vec::new()
                }
                other => other?,
            };

            tsm.written_once(dir)?;

            Ok(Evidence { report, auxblob })
        })
    }

    /// Wykonuje `work` we własnym, nowym wpisie i usuwa wpis po nim, także po błędzie.
    fn with_entry<T>(
        &self,
        work: impl FnOnce(&Tsm, &Path) -> Result<T, TsmError>,
    ) -> Result<T, TsmError> {
        let mut next = self
            .next
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = self
            .base
            .join(format!("aura-cell-{}-{}", std::process::id(), *next));
        *next += 1;

        self.fs.mkdir(&dir).map_err(|source| TsmError::Io {
            step: "mkdir",
            path: dir.clone(),
            source,
        })?;
        let result = work(self, &dir);
        if let Err(error) = self.fs.rmdir(&dir) {
            tracing::warn!(entry = %dir.display(), %error, "the report entry stays in configfs");
        }

        result
    }

    fn written_once(&self, dir: &Path) -> Result<(), TsmError> {
        let generation = self.attribute(dir, "generation")?;
        match generation.parse::<u64>() {
            Ok(1) => Ok(()),
            Ok(writes) => Err(TsmError::Conflict(writes)),
            Err(_) => Err(TsmError::Generation(generation)),
        }
    }

    fn attribute(&self, dir: &Path, name: &str) -> Result<String, TsmError> {
        let bytes = self.read(&dir.join(name))?;
        let text = String::from_utf8_lossy(&bytes);

        Ok(text.strip_suffix('\n').unwrap_or(&text).to_owned())
    }

    fn read(&self, file: &Path) -> Result<Vec<u8>, TsmError> {
        self.fs.read(file).map_err(|source| TsmError::Io {
            step: "read",
            path: file.to_owned(),
            source,
        })
    }
}

/// Montuje configfs w [`CONFIGFS`], gdy configfs-tsm nie ma, a operator na to pozwolił
/// (`AURA_CELL_MOUNT_CONFIGFS=1` razem z `CAP_SYS_ADMIN`). `/sys` może zostać tylko do odczytu:
/// montaż na katalogu nie zapisuje do systemu plików, w którym ten leży.
pub fn mount_configfs() -> Result<(), TsmError> {
    #[cfg(target_os = "linux")]
    {
        use rustix::mount::{MountFlags, mount};

        mount(
            "configfs",
            CONFIGFS,
            "configfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        )
        .map_err(|errno| TsmError::Mount(errno.into()))
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(TsmError::Mount(io::Error::new(
            io::ErrorKind::Unsupported,
            "configfs is Linux only",
        )))
    }
}

/// Raport dev: [`DEV_MAGIC`] i `report_data`, bez TEE.
pub fn dev(report_data: &[u8; 64]) -> Evidence {
    Evidence {
        report: [&DEV_MAGIC[..], &report_data[..]].concat(),
        auxblob: Vec::new(),
    }
}

/// Źródło raportu komórki.
#[derive(Debug)]
pub enum Reporter {
    Dev,
    Tsm(Tsm),
}

impl Reporter {
    pub fn platform(&self) -> Platform {
        match self {
            Reporter::Dev => Platform::Dev,
            Reporter::Tsm(tsm) => tsm.platform(),
        }
    }

    pub fn quote(&self, report_data: &[u8; 64]) -> Result<Evidence, TsmError> {
        match self {
            Reporter::Dev => Ok(dev(report_data)),
            Reporter::Tsm(tsm) => tsm.quote(report_data),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use super::*;

    /// Atrapa configfs-tsm jądra: wpis z atrybutami po `mkdir`, raport z `inblob`, licznik zapisów
    /// i usterki do wstrzyknięcia.
    #[derive(Default)]
    struct Kernel {
        state: Mutex<State>,
    }

    #[derive(Default)]
    struct State {
        base: bool,
        provider: String,
        auxblob: Option<Vec<u8>>,
        entries: BTreeMap<PathBuf, Entry>,
        /// Ile razy obcy piszący zapisze do każdego wpisu przy odczycie `outblob`.
        racer: u64,
        empty: bool,
        /// Dostawca po pierwszym wpisie (wymiana sterownika między wpisami).
        provider_later: Option<String>,
        made: u64,
        removed: BTreeSet<PathBuf>,
        rmdir_fails: bool,
    }

    #[derive(Default)]
    struct Entry {
        inblob: Option<Vec<u8>>,
        generation: u64,
        provider: String,
    }

    impl Kernel {
        fn new(provider: &str) -> Arc<Kernel> {
            let kernel = Kernel::default();
            {
                let mut state = kernel.state.lock().unwrap();
                state.base = true;
                state.provider = provider.to_owned();
            }

            Arc::new(kernel)
        }

        fn with(&self, change: impl FnOnce(&mut State)) {
            change(&mut self.state.lock().unwrap());
        }
    }

    fn split(path: &Path) -> (PathBuf, String) {
        (
            path.parent().unwrap().to_owned(),
            path.file_name().unwrap().to_string_lossy().into_owned(),
        )
    }

    fn missing() -> io::Error {
        io::Error::from(io::ErrorKind::NotFound)
    }

    impl Configfs for Arc<Kernel> {
        fn exists(&self, dir: &Path) -> bool {
            dir == Path::new("/tsm") && self.state.lock().unwrap().base
        }

        fn mkdir(&self, dir: &Path) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            if state.entries.contains_key(dir) {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }

            let provider = match (&state.provider_later, state.made) {
                (Some(later), 1..) => later.clone(),
                _ => state.provider.clone(),
            };
            state.made += 1;
            state.entries.insert(
                dir.to_owned(),
                Entry {
                    provider,
                    ..Entry::default()
                },
            );

            Ok(())
        }

        fn rmdir(&self, dir: &Path) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            if state.rmdir_fails {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }

            state.entries.remove(dir).ok_or_else(missing)?;
            state.removed.insert(dir.to_owned());

            Ok(())
        }

        fn read(&self, file: &Path) -> io::Result<Vec<u8>> {
            let (dir, name) = split(file);
            let mut state = self.state.lock().unwrap();
            let (racer, empty, auxblob) = (state.racer, state.empty, state.auxblob.clone());
            let entry = state.entries.get_mut(&dir).ok_or_else(missing)?;

            match name.as_str() {
                "provider" => Ok(format!("{}\n", entry.provider).into_bytes()),
                "generation" => Ok(format!("{}\n", entry.generation).into_bytes()),
                "outblob" => {
                    let inblob = entry
                        .inblob
                        .clone()
                        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                    entry.generation += racer;
                    if empty {
                        return Ok(Vec::new());
                    }

                    Ok([b"REPORT".as_slice(), &inblob].concat())
                }
                "auxblob" => auxblob.ok_or_else(missing),
                _ => Err(missing()),
            }
        }

        fn write(&self, file: &Path, data: &[u8]) -> io::Result<()> {
            let (dir, name) = split(file);
            let mut state = self.state.lock().unwrap();
            let entry = state.entries.get_mut(&dir).ok_or_else(missing)?;
            if name != "inblob" {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }

            entry.inblob = Some(data.to_vec());
            entry.generation += 1;

            Ok(())
        }
    }

    fn open(kernel: &Arc<Kernel>) -> Result<Tsm, TsmError> {
        Tsm::open(Box::new(Arc::clone(kernel)), Path::new("/tsm"))
    }

    const DATA: [u8; 64] = [7; 64];

    #[test]
    fn a_report_comes_from_its_own_entry_which_goes_away() {
        for (provider, platform) in [("sev_guest", Platform::Snp), ("tdx_guest", Platform::Tdx)] {
            let kernel = Kernel::new(provider);
            kernel.with(|state| state.auxblob = Some(b"certs".to_vec()));
            let tsm = open(&kernel).unwrap();
            assert_eq!(tsm.platform(), platform);

            assert_eq!(
                tsm.quote(&DATA).unwrap(),
                Evidence {
                    report: [b"REPORT".as_slice(), &DATA].concat(),
                    auxblob: b"certs".to_vec()
                }
            );
            assert_eq!(
                tsm.quote(&[1; 64]).unwrap().report,
                [b"REPORT".as_slice(), &[1; 64]].concat()
            );

            let state = kernel.state.lock().unwrap();
            assert!(
                state.entries.is_empty(),
                "entries stay: {:?}",
                state.entries.keys().collect::<Vec<_>>()
            );
            assert_eq!(
                state.removed.len(),
                3,
                "the probe and two reports, each in its own entry"
            );
        }
    }

    #[test]
    fn a_provider_without_auxblob_gives_an_empty_one() {
        let kernel = Kernel::new("tdx_guest");
        assert_eq!(
            open(&kernel).unwrap().quote(&DATA).unwrap().auxblob,
            Vec::<u8>::new()
        );
    }

    #[test]
    fn only_sev_guest_and_tdx_guest_are_providers() {
        for provider in ["", "sev-guest", "tdx_guest ", "arm_cca_guest", "SEV_GUEST"] {
            let kernel = Kernel::new(provider);
            assert!(
                matches!(open(&kernel), Err(TsmError::Provider(p)) if p == provider),
                "{provider:?}"
            );
            assert!(
                kernel.state.lock().unwrap().entries.is_empty(),
                "the probe stays for {provider:?}"
            );
        }
    }

    #[test]
    fn a_missing_tsm_is_an_error_that_names_the_operator_setting() {
        let kernel = Kernel::new("sev_guest");
        kernel.with(|state| state.base = false);

        let error = open(&kernel).err().unwrap();
        assert!(matches!(error, TsmError::Missing(_)));
        assert!(
            error.to_string().contains("AURA_CELL_MOUNT_CONFIGFS=1"),
            "{error}"
        );
    }

    #[test]
    fn another_writer_in_the_entry_fails_the_report() {
        let kernel = Kernel::new("sev_guest");
        let tsm = open(&kernel).unwrap();
        kernel.with(|state| state.racer = 1);

        assert!(matches!(tsm.quote(&DATA), Err(TsmError::Conflict(2))));
        assert!(kernel.state.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn a_changed_provider_fails_the_report() {
        let kernel = Kernel::new("sev_guest");
        kernel.with(|state| state.provider_later = Some("tdx_guest".to_owned()));
        let tsm = open(&kernel).unwrap();

        assert!(
            matches!(tsm.quote(&DATA), Err(TsmError::ProviderChanged { was, now }) if was == "sev_guest" && now == "tdx_guest")
        );
    }

    #[test]
    fn an_empty_report_is_an_error() {
        let kernel = Kernel::new("sev_guest");
        let tsm = open(&kernel).unwrap();
        kernel.with(|state| state.empty = true);

        assert!(matches!(tsm.quote(&DATA), Err(TsmError::Empty)));
    }

    #[test]
    fn a_report_entry_that_stays_does_not_fail_the_report() {
        let kernel = Kernel::new("sev_guest");
        let tsm = open(&kernel).unwrap();
        kernel.with(|state| state.rmdir_fails = true);

        assert!(tsm.quote(&DATA).is_ok());
        assert!(
            tsm.quote(&DATA).is_ok(),
            "the next report takes a new entry"
        );
    }

    #[test]
    fn the_dev_report_is_the_magic_and_the_report_data() {
        let mut want = b"DEV\0".to_vec();
        want.extend_from_slice(&DATA);
        assert_eq!(
            Reporter::Dev.quote(&DATA).unwrap(),
            Evidence {
                report: want,
                auxblob: Vec::new()
            }
        );
        assert_eq!(Reporter::Dev.platform().name(), "dev");
    }
}
