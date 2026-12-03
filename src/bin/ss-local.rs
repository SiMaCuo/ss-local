#![windows_subsystem = "windows"]
use clap::{Arg, Command};
use log::info;
use simplelog::{format_description, ConfigBuilder, LevelFilter, LevelPadding, WriteLogger};
use std::fs::OpenOptions;
use std::io::BufWriter;
use shadowsocks::service;
use std::path::{Path, PathBuf};
use tokio::{
    self,
    signal::{
        self,
        unix::{SignalKind, signal},
    },
};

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

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("logs/ss-local.log")
        .expect("open ss-local.log file FAILED!");
    let buf_writer = BufWriter::with_capacity(1024, file);
    let mut builder = ConfigBuilder::new();
    let _ = builder.set_time_offset_to_local();
    let log_conf = builder.set_time_format_custom(format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3]"
        ))
        .set_max_level(LevelFilter::Error)
        .set_thread_level(LevelFilter::Off)
        .set_target_level(LevelFilter::Off)
        .set_location_level(LevelFilter::Off)
        .set_level_padding(LevelPadding::Off)
        .build();
    WriteLogger::init(LevelFilter::Info, log_conf, buf_writer).expect("simplelog init FAILED!");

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

            rt.block_on(async {
                let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
                tokio::select! {
                _ = srv.serve() => {}
                _ = signal::ctrl_c() => { info!("Received SIGINT (Ctrl-C), shutting down..."); }
                _ = sigterm.recv() => { info!("Received SIGTERM, shutting down..."); }
                }
            });

            Ok(())
        });

    log::logger().flush();
}
