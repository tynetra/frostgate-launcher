#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod engine;
mod mirrors;
mod network;
mod source;
#[cfg(test)]
mod tests;
use anyhow::{Context, Result, ensure};
use engine::{Install, Plan, checked};
use serde::{Deserialize, Serialize};
use source::Cdn;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    process::{Child, Command},
    sync::{Arc, Mutex},
};
use tauri::Manager;

#[derive(Default, Serialize, Deserialize)]
struct Config {
    #[serde(default)]
    mirrors: Option<mirrors::SignedList>,
    folder: Option<PathBuf>,
    games: BTreeMap<PathBuf, Install>,
}
struct App {
    config: Config,
    path: PathBuf,
    plan: Option<Plan>,
    child: Option<Child>,
    _lock: fs::File,
}
type Shared = Arc<Mutex<App>>;
impl App {
    fn save(&self) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
        serde_json::to_writer(&mut file, &self.config)?;
        file.as_file().sync_all()?;
        file.persist(&self.path)?;
        Ok(())
    }
    fn run(
        &mut self,
        action: &str,
        selection: Option<PathBuf>,
        progress: impl Fn(usize, usize),
    ) -> Result<serde_json::Value> {
        if self
            .child
            .as_mut()
            .is_some_and(|c| !matches!(c.try_wait(), Ok(Some(_))))
        {
            ensure!(action == "status", "Сначала закройте игру")
        } else {
            self.child = None
        }
        if let Some(folder) = selection {
            ensure!(
                folder.parent().is_some() && folder.is_dir(),
                "Выберите папку игры"
            );
            ensure!(
                checked(&folder, "Wow.exe")?.is_file()
                    || fs::read_dir(&folder)?.next().is_none()
                    || self.config.games.contains_key(&folder),
                "Выберите пустую папку или папку с Wow.exe"
            );
            self.plan = None;
            self.config.folder = Some(folder);
            self.save()?;
        }
        if !matches!(action, "choose" | "status") {
            let root = self.config.folder.clone().context("Выберите папку")?;
            let mut game = self.config.games.get(&root).cloned().unwrap_or_default();
            match action {
                "check" => {
                    self.plan = None;
                    let (cdn, key) = Cdn::connect(&mut self.config.mirrors, true)?;
                    self.save()?;
                    let ms = cdn.resolve(&key, &mut game.trust)?;
                    let plan = engine::plan(&root, &game, ms, progress)?;
                    if plan.info.count == 0 {
                        game = plan.next.clone();
                    }
                    self.config.games.insert(root, game);
                    self.save()?;
                    self.plan = Some(plan);
                }
                "apply" => {
                    let plan = self.plan.take().context("Повторите проверку")?;
                    let (cdn, _) = Cdn::connect(&mut self.config.mirrors, false)?;
                    engine::apply(&cdn, &root, &plan, progress, || {
                        game.pending = true;
                        self.config.games.insert(root.clone(), game);
                        self.save()
                    })?;
                    self.config.games.insert(root, plan.next);
                    self.save()?;
                }
                "play" => {
                    ensure!(!game.pending, "Завершите обновление");
                    let exe = checked(&root, "Wow.exe")?;
                    ensure!(exe.is_file(), "Нет Wow.exe");
                    if let Some(h) = game.files.get("wow.exe") {
                        ensure!(
                            engine::hash(&exe)?.as_ref() == Some(h),
                            "Wow.exe изменён. Проверьте файлы"
                        )
                    }
                    self.child = Some(
                        Command::new(exe)
                            .current_dir(root)
                            .spawn()
                            .context("Ошибка запуска игры")?,
                    );
                }
                _ => anyhow::bail!("Неизвестная команда"),
            }
        }
        let folder = self.config.folder.as_ref();
        let game = folder.and_then(|r| self.config.games.get(r));
        Ok(
            serde_json::json!({"smoke":smoke(),"folder":folder,"online":Cdn::configured(),"playing":self.child.is_some(),
 "ready":folder.is_some_and(|r|checked(r,"Wow.exe").is_ok_and(|f|f.is_file())) && !game.is_some_and(|g|g.pending),
 "pending":game.is_some_and(|g|g.pending),"version":game.map(|g|&g.version),"plan":self.plan.as_ref().map(|p|&p.info)}),
        )
    }
}
fn smoke() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|s| s == "--smoke-test")
}
#[tauri::command]
fn rendered(app: tauri::AppHandle) {
    if smoke() {
        println!("Frostgate UI ready");
        app.exit(42);
    }
}
#[tauri::command]
async fn perform(
    state: tauri::State<'_, Shared>,
    action: String,
    progress: tauri::ipc::Channel<(usize, usize)>,
) -> Result<serde_json::Value, String> {
    let app = state.inner().clone();
    let folder = if action == "choose" {
        rfd::AsyncFileDialog::new()
            .set_title("Папка клиента Frostgate")
            .pick_folder()
            .await
            .map(|p| p.path().to_owned())
    } else {
        None
    };
    tauri::async_runtime::spawn_blocking(move || {
        app.try_lock()
            .map_err(|_| "Операция уже выполняется".to_string())?
            .run(&action, folder, |i, n| {
                if i == 1 || i == n || i.is_multiple_of(10) {
                    let _ = progress.send((i, n));
                }
            })
            .map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}
fn main() {
    let result = tauri::Builder::default()
        .setup(|app| {
            let tmp = if smoke() {
                Some(tempfile::tempdir()?)
            } else {
                None
            };
            let dir = match &tmp {
                Some(t) => t.path().to_owned(),
                None => app.path().app_local_data_dir()?,
            };
            app.manage(tmp);
            fs::create_dir_all(&dir)?;
            let lock = fs::File::create(dir.join("launcher.lock"))?;
            fs2::FileExt::try_lock_exclusive(&lock).context("Лаунчер уже открыт")?;
            let path = dir.join("state.json");
            let mut config: Config = if path.try_exists()? {
                serde_json::from_slice(&fs::read(&path)?)?
            } else {
                Config::default()
            };
            if !smoke()
                && config.folder.is_none()
                && let Some(root) = std::env::current_exe()?.parent()
                && checked(root, "Wow.exe").is_ok_and(|p| p.is_file())
            {
                config.folder = Some(root.to_owned())
            }
            app.manage(Arc::new(Mutex::new(App {
                config,
                path,
                plan: None,
                child: None,
                _lock: lock,
            })));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![perform, rendered])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        rfd::MessageDialog::new()
            .set_title("Frostgate Launcher")
            .set_description(e.to_string())
            .show();
    }
}
