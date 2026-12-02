#![windows_subsystem = "windows"]
use clap::{Arg, Command};
use log::info;
use log4rs;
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
                .help("user config file, default is files/config.json"),
        )
        .arg(
            Arg::new("logconfig")
                .short('l')
                .long("logconfig")
                .value_name("FILE")
                .default_value("files/log4rs.json")
                .help("log config file, default is files/log4rs.json"),
        )
        .get_matches();

    let dir = {
        let mut p = PathBuf::from(std::env::current_exe().unwrap());
        p.pop();
        p
    };

    let mut log4 = dir.clone();
    log4.push(Path::new(matches.get_one::<String>("logconfig").unwrap()));
    if log4.is_file() == false {
        let msg = format!(
            "ss-local log configure file not found at: {log4:?}, use --help option for more information."
        );
        println!("{msg}");

        return;
    }
    log4rs::init_file(log4, Default::default()).unwrap();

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
