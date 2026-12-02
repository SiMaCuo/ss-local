#![windows_subsystem = "windows"]
use clap::{Arg, Command};
use log::info;
use flexi_logger::{Cleanup, Criterion, FileSpec, Logger, Naming, WriteMode};
use shadowsocks::service;
use std::path::{Path, PathBuf};
use tokio;

fn main() {
    let matches = Command::new("ss-local")
        .version("0.1.4")
        .author("simacuo")
        .about("shadownsock implementation for learn rustlang")
        .arg(
            Arg::new("config")
                .short('c')
                .long("config")
                .value_name("FILE")
                .default_value("files/config.json")
                .help("user config file."),
        )
        .arg(
            Arg::new("logconfig")
                .short('l')
                .long("logconfig")
                .value_name("FILE")
                .default_value("files/flexi.toml")
                .help("log config file."),
        )
        .get_matches();

    
    // let __log_conf_path = Path::new(matches.get_one::<String>("logconfig").unwrap());
    let _logger_handle = Logger::try_with_str("info")
        .expect("Failed to parse default log spec")
        .log_to_file(
            FileSpec::default()
                .directory("logs")
                .basename("ss-local"),
        )
        .append()
        .rotate(
            Criterion::Size(20*1024*1024),
            Naming::Numbers,
            Cleanup::KeepLogFiles(5),
        )
        .format(|w, now, record| {
            write!(
                w,
                "{} [{}] {}",
                now.format("%Y-%m-%d %H:%M:%S%.3f"),
                record.level(),
                record.args()
            )
        })
        .write_mode(WriteMode::BufferAndFlushWith(
            1024,
            std::time::Duration::from_millis(500)))
        .start()
        .expect("Failed to start logger");

    let dir = {
        let mut p = PathBuf::from(std::env::current_exe().unwrap());
        p.pop();
        p
    };

    let mut conf = dir.clone();
    conf.push(Path::new(matches.get_one::<String>("config").unwrap()));
    if conf.is_file() == false {
        let msg = format!(
            "ss-local configure file not found at: {conf:?}, use --help option for more information."
        );
        println!("{msg}");
        info!("{msg}");

        return;
    }

    let _ = service::Service::new(dir, &conf)
        .map_err(|err| {
            println!("launch failed: {err}");
            info!("launch failed: {err}");

            err
        })
        .and_then(|mut srv| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("tokio-worker")
                .build()
                .expect("failed to build tokio runtime");

            rt.block_on(srv.serve());

            Ok(())
        });
}
