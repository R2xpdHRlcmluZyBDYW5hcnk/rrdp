//! Hot replacement of the GeoIP cache. Only the controller can switch live banks.
use super::{call, fast, snapshot, Database, Routing, Snapshot};
use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

// An atomic replacement can have exactly the same mtime and size.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp(u64, u64, u64, SystemTime);
fn stamp(path: &Path) -> Result<Option<Stamp>> {
    match path.metadata() {
        Ok(f) => Ok(Some(Stamp(f.dev(), f.ino(), f.len(), f.modified()?))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[derive(Default)]
pub(super) struct Image {
    pub db: Database,
    bytes: Vec<u8>,
    stamp: Option<Stamp>,
}
impl Image {
    fn read(r: &Routing, path: &Path) -> Result<Self> {
        let before = stamp(path)?;
        ensure!(path.metadata()?.is_file(), "non-regular GeoIP path");
        let mut bytes = Vec::new();
        File::open(path)?
            .take(r.max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= r.max_bytes, "oversized GeoIP");
        let db = r.decode(&bytes)?;
        ensure!(stamp(path)? == before, "GeoIP changed while reading");
        Ok(Self {
            db,
            bytes,
            stamp: before,
        })
    }
}
pub(super) fn load(r: &Routing) -> Result<Image> {
    if r.categories().is_empty() {
        return Ok(Image::default());
    }
    Image::read(r, Path::new(&r.geoip_file)).context("read GeoIPList")
}

fn lock_directory(r: &Routing) -> Result<File> {
    let lock = fs::File::open(
        Path::new(&r.geoip_file)
            .parent()
            .context("database directory")?,
    )?;
    ensure!(
        unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&lock),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        } == 0,
        "GeoIP update already in progress"
    );
    Ok(lock)
}

// Create exclusive same-directory files. A leftover path from an interrupted
// download must never be reused as curl's output (it could be a link).
struct Temp(PathBuf);
impl Temp {
    fn new(dest: &str, suffix: &str) -> Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos();
        let path = PathBuf::from(format!("{dest}.{nonce}.{suffix}"));
        File::create_new(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// The directory lock covers the entire lifetime of the temporary files,
// including the handoff between the download worker and the poll loop.
struct Download {
    temp: Temp,
    _lock: File,
    original: Option<Stamp>,
    image: Image,
}
fn download(r: &Routing) -> Result<Download> {
    ensure!(
        r.timeout_seconds > 0 && r.max_bytes > 0,
        "missing download limits"
    );
    ensure!(!r.categories().is_empty(), "no GeoIP groups configured");
    let lock = lock_directory(r)?;
    let dest = Path::new(&r.geoip_file);
    let mut staged = Download {
        _lock: lock,
        original: stamp(dest)?,
        temp: Temp::new(&r.geoip_file, "next")?,
        image: Image::default(),
    };
    let temp = &staged.temp.0;
    let sumfile = Temp::new(&r.geoip_file, "checksum")?;
    let checksum = &sumfile.0;
    let download = |url: &str, target: &Path, limit: u64| -> Result<()> {
        ensure!(url.starts_with("https://"), "GeoIP needs HTTPS");
        let args = [
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            &r.timeout_seconds.to_string(),
            "--max-filesize",
            &limit.to_string(),
            "--output",
            target.to_str().context("GeoIP path")?,
            "--",
            url,
        ];
        call("curl", &args, None)?;
        ensure!(target.metadata()?.len() <= limit, "oversized GeoIP");
        Ok(())
    };

    download(&r.url, temp, r.max_bytes)?;
    download(&r.checksum_url, checksum, 4096)?;
    let sum = fs::read_to_string(checksum)?;
    let expect = sum.split_whitespace().next().context("empty checksum")?;
    let hash = call("sha256sum", &["--", temp.to_str().unwrap()], None)?;
    ensure!(
        expect.len() == 64 && hash[..64].eq_ignore_ascii_case(expect),
        "SHA256 mismatch"
    );
    staged.image = Image::read(r, temp)?;
    File::open(temp)?.sync_all()?;
    Ok(staged)
}
impl Download {
    fn store(&self, r: &Routing) -> Result<()> {
        let dest = Path::new(&r.geoip_file);
        ensure!(
            stamp(dest)? == self.original && stamp(&self.temp.0)? == self.image.stamp,
            "GeoIP changed during download"
        );
        fs::rename(&self.temp.0, dest).context("install GeoIP cache")?;
        Ok(())
    }
}

// Cold start and explicit fetch have no live BPF handle. Apply the same
// category and full routing snapshot budget before replacing the cache.
pub fn fetch(r: &Routing) -> Result<()> {
    let staged = download(r)?;
    fast::capacity(&snapshot(r, None)?, &staged.image.db, r.conntrack.prefixes)?;
    staged.store(r)?;
    eprintln!("GeoIP updated");
    Ok(())
}

pub(super) struct State {
    live: Image,
    worker: Option<JoinHandle<Result<Download>>>,
    timer: (Instant, Duration),
    // A route expansion might have exceeded the currently active budget.
    // Validate against that topology too before accepting a smaller database.
    reserved: u64,
}
impl State {
    pub fn new(r: &Routing) -> Result<Self> {
        let live = load(r)?;
        let age = live
            .stamp
            .and_then(|s| s.3.elapsed().ok())
            .unwrap_or_default();
        Ok(Self {
            live,
            worker: None,
            reserved: 0,
            timer: (
                Instant::now(),
                Duration::from_secs(r.interval_seconds).saturating_sub(age),
            ),
        })
    }
    pub fn database(&self) -> &Database {
        &self.live.db
    }

    // Used if the final selector write fails, or if an out-of-process
    // replacement is invalid. Never restore over a newer file.
    fn restore(&mut self, r: &Routing, observed: Option<Stamp>) -> Result<()> {
        let dest = Path::new(&r.geoip_file);
        ensure!(stamp(dest)? == observed, "newer GeoIP file present");
        if observed.is_some() {
            ensure!(dest.symlink_metadata()?.is_file(), "non-regular GeoIP path");
        }
        let tmp = Temp::new(&r.geoip_file, "restore")?;
        let mut file = File::options().write(true).open(&tmp.0)?;
        file.write_all(&self.live.bytes)?;
        if let Some(s) = self.live.stamp {
            file.set_modified(s.3)?;
        }
        file.sync_all()?;
        let saved = stamp(&tmp.0)?;
        ensure!(stamp(dest)? == observed, "GeoIP replaced while restoring");
        fs::rename(&tmp.0, dest)?;
        self.live.stamp = saved;
        Ok(())
    }

    fn accept(
        &mut self,
        r: &Routing,
        s: &Snapshot,
        fast: &mut fast::Fast,
        pending: Download,
    ) -> Result<()> {
        ensure!(
            pending.original == self.live.stamp,
            "another GeoIP update is pending"
        );
        fast::check_budget(self.reserved, &pending.image.db, r.conntrack.prefixes)?;
        let bank = fast.prepare(r, s, &pending.image.db)?;
        let stored = pending.store(r);
        let replaced = stored.is_ok();
        if let Err(error) = fast.publish(bank, stored) {
            if replaced {
                self.restore(r, pending.image.stamp)
                    .context("restore previous GeoIP after selector failure")?;
            }
            return Err(error);
        }
        self.live = pending.image;
        Ok(())
    }

    fn reload(
        &mut self,
        r: &Routing,
        s: &Snapshot,
        fast: &mut fast::Fast,
        observed: Option<Stamp>,
    ) -> Result<()> {
        let _lock = lock_directory(r)?;
        let attempt = (|| -> Result<Image> {
            let image = load(r)?;
            ensure!(image.stamp == observed, "concurrent GeoIP replacement");
            fast::check_budget(self.reserved, &image.db, r.conntrack.prefixes)?;
            let bank = fast.prepare(r, s, &image.db)?;
            ensure!(
                stamp(Path::new(&r.geoip_file))? == observed,
                "concurrent GeoIP replacement"
            );
            fast.publish(bank, Ok(()))?;
            Ok(image)
        })();
        match attempt {
            Ok(image) => self.live = image,
            Err(e) => {
                if let Err(rollback) = self.restore(r, observed) {
                    eprintln!("GeoIP cache restore failed: {rollback:#}");
                }
                return Err(e);
            }
        }
        Ok(())
    }

    fn step(&mut self, r: &Routing, s: &Snapshot, fast: &mut fast::Fast) -> Result<bool> {
        if let Some(job) = &self.worker {
            if !job.is_finished() {
                return Ok(false);
            }
            let pending = self
                .worker
                .take()
                .context("missing GeoIP worker")?
                .join()
                .map_err(|_| anyhow::anyhow!("GeoIP worker failed"))??;
            self.accept(r, s, fast, pending)?;
            return Ok(true);
        }
        let observed = stamp(Path::new(&r.geoip_file))?;
        if observed != self.live.stamp {
            self.reload(r, s, fast, observed)?;
            return Ok(true);
        }
        if r.update && self.timer.0.elapsed() >= self.timer.1 {
            let cfg = r.clone();
            self.worker = Some(
                thread::Builder::new()
                    .name("geoip".into())
                    .spawn(move || download(&cfg))?,
            );
        }
        Ok(false)
    }

    // A failed candidate never returns an error to the routing service.
    pub fn poll(&mut self, r: &Routing, s: &Snapshot, fast: &mut fast::Fast, observed_base: u64) {
        self.reserved = observed_base;
        if self.live.db.is_empty() {
            return;
        }
        let seconds = match self.step(r, s, fast) {
            Ok(false) => return,
            Ok(true) => {
                eprintln!("GeoIP updated: routing snapshot published");
                r.interval_seconds
            }
            Err(e) => {
                eprintln!("GeoIP retained: {e:#}");
                r.retry_seconds
            }
        };
        self.timer = (Instant::now(), Duration::from_secs(seconds));
    }
}
