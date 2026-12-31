//! Build with rustc -O --edition 2021. All 5000 client sockets remain open
//! throughout each load test. Each timestamp belongs to a validated echo.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, Instant},
};
const FLOWS: usize = 5000;
const DATA: usize = 1200;
const SERVER: &str = "10.2.0.2:9231";
const BATCH: usize = 64;
const PROBES: usize = 5 * FLOWS;
fn server() {
    let udp = UdpSocket::bind(SERVER).unwrap();
    std::thread::spawn(move || {
        let mut b = [0; DATA];
        loop {
            let (n, from) = udp.recv_from(&mut b).unwrap();
            assert_eq!(udp.send_to(&b[..n], from).unwrap(), n);
        }
    });
    let listener = TcpListener::bind(SERVER).unwrap();
    let mut connections = Vec::with_capacity(FLOWS);
    for _ in 0..FLOWS {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_nodelay(true).unwrap();
        // Serial handshake makes accept order deterministic.
        socket.write_all(&[1]).unwrap();
        connections.push(socket);
    }
    let mut b = [0; DATA];
    loop {
        for socket in &mut connections {
            if socket.read_exact(&mut b[..1]).is_err() {
                return;
            }
            let size = if b[0] == 1 { 64 } else { DATA };
            socket.read_exact(&mut b[1..size]).unwrap();
            socket.write_all(&b[..size]).unwrap();
        }
    }
}
enum Client {
    Udp(UdpSocket),
    Tcp(TcpStream),
}
impl Client {
    fn new(tcp: bool, i: usize) -> Self {
        let timeout = Some(Duration::from_secs(2));
        if tcp {
            let mut s =
                TcpStream::connect_timeout(&SERVER.parse().unwrap(), timeout.unwrap()).unwrap();
            s.set_nodelay(true).unwrap();
            s.set_read_timeout(timeout).unwrap();
            let mut one = [0];
            s.read_exact(&mut one).unwrap();
            assert_eq!(one, [1]);
            Self::Tcp(s)
        } else {
            let s = UdpSocket::bind(("10.1.0.2", 20000 + i as u16)).unwrap();
            s.connect(SERVER).unwrap();
            s.set_read_timeout(timeout).unwrap();
            Self::Udp(s)
        }
    }
    fn send(&mut self, b: &[u8]) {
        match self {
            Self::Udp(s) => assert_eq!(s.send(b).unwrap(), b.len()),
            Self::Tcp(s) => s.write_all(b).unwrap(),
        }
    }
    fn receive(&mut self, b: &mut [u8]) -> bool {
        match self {
            Self::Udp(s) => match s.recv(b) {
                Ok(n) => {
                    assert_eq!(n, b.len());
                    true
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    false
                }
                Err(e) => panic!("{e}"),
            },
            Self::Tcp(s) => {
                s.read_exact(b).unwrap();
                true
            }
        }
    }
}
fn run(mode: &str, tcp: bool) {
    let mut sockets: Vec<_> = (0..FLOWS).map(|i| Client::new(tcp, i)).collect();
    let protocol = if tcp { "tcp" } else { "udp" };
    let seconds = std::env::var("SECONDS_PER_RUN")
        .unwrap_or("5".into())
        .parse::<u64>()
        .unwrap();
    assert!(seconds > 0);
    let mut b = [0x5a; DATA];
    let mut reply = [0u8; DATA];
    let mut seq = 0usize;
    for stage in 0..3 {
        let mut active = [false; FLOWS];
        let mut loss = 0;
        let mut sample = Vec::with_capacity(PROBES);
        let mut count = 0usize;
        let start = Instant::now();
        let size = if stage == 1 { 64 } else { DATA };
        b[0] = if stage == 1 { 1 } else { 2 };
        loop {
            if match stage {
                0 => count == FLOWS,
                1 => count == PROBES,
                _ => start.elapsed().as_secs() >= seconds,
            } {
                break;
            }
            let width = if stage == 2 { BATCH } else { 1 };
            if stage == 1 {
                let due = start + Duration::from_micros(200 * count as u64);
                while Instant::now() < due {
                    std::hint::spin_loop()
                }
            }
            let sent = Instant::now();
            for j in seq..seq + width {
                b[1..9].copy_from_slice(&j.to_be_bytes());
                sockets[j % FLOWS].send(&b[..size]);
            }
            for j in seq..seq + width {
                if !sockets[j % FLOWS].receive(&mut reply[..size]) {
                    loss += 1;
                    continue;
                }
                let us = sent.elapsed().as_nanos() as u64;
                b[1..9].copy_from_slice(&j.to_be_bytes());
                assert_eq!(&reply[..size], &b[..size], "bad echo at {j}");
                active[j % FLOWS] = true;
                if stage == 1 {
                    sample.push(us)
                }
            }
            seq += width;
            count += width;
        }
        let elapsed = start.elapsed().as_secs_f64();
        let seen = active.iter().filter(|&&x| x).count();
        assert_eq!(seen, FLOWS, "{protocol} stage {stage} lost={loss}");
        assert_eq!(loss, 0, "missing responses");
        if stage == 1 {
            sample.sort_unstable();
            println!("{mode},{protocol},rtt,{seen},{size},{count},{loss},{elapsed:.6},{:.3},{:.3},{:.3},",sample[PROBES/2-1] as f64/1000.,sample[PROBES*95/100-1] as f64/1000.,sample[PROBES*99/100-1] as f64/1000.);
        }
        if stage == 2 {
            println!(
                "{mode},{protocol},load,{seen},{size},{count},{loss},{elapsed:.6},,,,{:.3}",
                count as f64 * size as f64 * 8. / (elapsed * 1e6)
            );
        }
    }
}
fn main() {
    let arg = std::env::args().nth(1).unwrap();
    if arg == "server" {
        server()
    } else {
        run(&arg, false);
        run(&arg, true)
    }
}
