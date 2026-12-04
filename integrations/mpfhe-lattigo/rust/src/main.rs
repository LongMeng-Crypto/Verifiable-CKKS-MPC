/// Runs the party-local prover or the public verifier.
fn main() {
    if let Err(error) = mpfhe_zk::cli::run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
