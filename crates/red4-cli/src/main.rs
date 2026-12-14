//! `red4 pack|unpack <input> <output> [-t N] [--ms SIZE] [--no-verify]`
//!
//! Use `-` for stdin/stdout.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: red4 pack|unpack <input> <output> [-t THREADS] [--ms MIN_SIZE] [--no-verify]\n\
         \n\
         pack    replace LZX chunks of RDLX containers with their decompressed bytes\n\
         unpack  restore the original data from a packed stream"
    );
    ExitCode::from(2)
}

fn parse_size(s: &str) -> Option<u32> {
    let s = s.to_ascii_lowercase();
    let (num, mul) = match s.trim_end_matches('b').chars().last()? {
        'k' => (&s[..s.trim_end_matches('b').len() - 1], 1u32 << 10),
        'm' => (&s[..s.trim_end_matches('b').len() - 1], 1 << 20),
        'g' => (&s[..s.trim_end_matches('b').len() - 1], 1 << 30),
        _ => (s.as_str(), 1),
    };
    num.parse::<u32>().ok()?.checked_mul(mul)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        return usage();
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let mut opts = red4::Options {
        threads,
        ..Default::default()
    };
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--threads" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse().ok()) {
                    Some(n) => opts.threads = n,
                    None => return usage(),
                }
            }
            "--ms" | "--min-size" => {
                i += 1;
                match args.get(i).and_then(|v| parse_size(v)) {
                    Some(n) if n > 0 => opts.min_size = n,
                    _ => return usage(),
                }
            }
            "--no-verify" => opts.verify = false,
            _ => return usage(),
        }
        i += 1;
    }
    let input: Box<dyn Read> = if args[1] == "-" {
        Box::new(io::stdin().lock())
    } else {
        match File::open(&args[1]) {
            Ok(f) => Box::new(f),
            Err(e) => {
                eprintln!("{}: {e}", args[1]);
                return ExitCode::FAILURE;
            }
        }
    };
    let output: Box<dyn Write> = if args[2] == "-" {
        Box::new(io::stdout().lock())
    } else {
        match File::create(&args[2]) {
            Ok(f) => Box::new(f),
            Err(e) => {
                eprintln!("{}: {e}", args[2]);
                return ExitCode::FAILURE;
            }
        }
    };
    let mut out = BufWriter::with_capacity(1 << 20, output);
    let res = match args[0].as_str() {
        "pack" => red4::pack(input, &mut out, &opts),
        "unpack" => red4::unpack(input, &mut out, &opts),
        _ => return usage(),
    };
    match res {
        Ok(s) => {
            eprintln!(
                "{} containers, {} chunks transformed, {} stored; {} -> {} bytes",
                s.containers, s.chunks_transformed, s.chunks_stored, s.bytes_in, s.bytes_out
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
