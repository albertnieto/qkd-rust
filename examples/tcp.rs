//! Two parties over TCP on this computer, with a simulated quantum channel.

use qkd_rust::protocol::{Alice, Auth, Bob, Config, Source};
use qkd_rust::psk::Pool;
use qkd_rust::sim::{simulate, Link};
use qkd_rust::transport::{run_alice, run_bob};
use std::net::{TcpListener, TcpStream};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::decoy();
    println!("sending 4 million pulses over 10 km (simulated)...");
    let (sent, measured) = simulate(1 << 22, 0.3, Source::Decoy, &cfg.decoy, &Link::default());
    let pool = Pool::generate(1024);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let mut bob = Bob::new(cfg.clone(), Auth::Psk(pool.clone()), measured)?;
    let server = std::thread::spawn(move || -> Result<_, String> {
        let mut stream = listener.accept().map_err(|e| e.to_string())?.0;
        run_bob(&mut bob, &mut stream).map_err(|e| e.to_string())
    });

    let mut alice = Alice::new(cfg, Auth::Psk(pool), sent)?;
    let mine = run_alice(&mut alice, &mut TcpStream::connect(address)?)?;
    let theirs = server.join().map_err(|_| "Bob's thread failed")??;

    println!("test error rate:  {:.2}%", 100.0 * mine.stats.qber);
    println!("phase error:      at most {:.2}%", 100.0 * mine.stats.phase_error);
    println!("secret key:       {} bits", mine.stats.secret_bits);
    println!("same key on both: {}", mine.key == theirs.key);
    Ok(())
}
