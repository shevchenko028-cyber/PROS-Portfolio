fn main() {
    if let Err(error) = pros_agent::run_stdio() {
        eprintln!("pros-agent startup/runtime error: {error}");
        std::process::exit(1);
    }
}
