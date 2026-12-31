pub fn info(event: &str, detail: &str) {
    log("info", event, detail);
}

pub fn warn(event: &str, detail: &str) {
    log("warn", event, detail);
}

pub fn error(event: &str, detail: &str) {
    log("error", event, detail);
}

fn log(level: &str, event: &str, detail: &str) {
    if detail.is_empty() {
        eprintln!("[aegis-core] level={level} event={event}");
    } else {
        eprintln!("[aegis-core] level={level} event={event} {detail}");
    }
}
