use aegis_core::*;
use std::io::Read;

fn usage() {
    println!(
        "Aegis 1.0.0 - all-in-one AI blocker (OLYSSIPO)\n\
         Usage:\n  aegis list\n  \
         aegis robots|nginx|apache|caddy|cloudflare [--all|--training|--search|--fetch]\n  \
         aegis check-ua \"<user-agent>\"\n  \
         aegis analyse <access.log>   (or - for stdin)\n  aegis dns hosts|dnsmasq|pihole|adguard [category...]\n  aegis decoy <site-seed> [path]   (decoy page for intruders)\n  aegis decoy-robots <site-seed>\n  aegis nginx-decoy|apache-decoy|caddy-decoy [--all]\n\
         Default policy blocks training crawlers + control tokens and keeps\n\
         search/user-fetch crawlers. robots.txt is voluntary; server rules\n\
         enforce at your edge. No tool blocks a determined scraper perfectly."
    );
}

fn selection(args: &[String]) -> Vec<&'static Crawler> {
    if args.iter().any(|a| a == "--all") {
        crawlers_in(&[Category::Training, Category::Search, Category::UserFetch, Category::ControlToken])
    } else if args.iter().any(|a| a == "--search") {
        crawlers_in(&[Category::Training, Category::ControlToken, Category::Search])
    } else if args.iter().any(|a| a == "--fetch") {
        crawlers_in(&[Category::Training, Category::ControlToken, Category::UserFetch])
    } else {
        crawlers_in(&default_categories())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        usage();
        return;
    };
    match cmd {
        "list" => {
            for c in CRAWLERS {
                println!(
                    "{:<24} {:<28} {:<14} robots:{}  {}",
                    c.token,
                    c.operator,
                    c.category.label(),
                    if c.honours_robots { "honours" } else { "may-ignore" },
                    c.note
                );
            }
            println!("\n{} known AI crawlers/tokens.", CRAWLERS.len());
        }
        "robots" => print!("{}", robots_txt(&selection(&args))),
        "nginx" => print!("{}", nginx_config(&selection(&args))),
        "apache" => print!("{}", apache_config(&selection(&args))),
        "caddy" => print!("{}", caddy_config(&selection(&args))),
        "cloudflare" => print!("{}", cloudflare_worker(&selection(&args))),
        "decoy" => {
            let seed = args.get(1).cloned().unwrap_or_else(|| "mysite".into());
            let path = args.get(2).cloned().unwrap_or_else(|| "/".into());
            print!("{}", decoy_article(&seed, &path));
        }
        "decoy-robots" => {
            let seed = args.get(1).cloned().unwrap_or_else(|| "mysite".into());
            print!("{}", decoy_robots(&seed));
        }
        "nginx-decoy" => print!("{}", nginx_decoy_config(&selection(&args))),
        "apache-decoy" => print!("{}", apache_decoy_config(&selection(&args))),
        "caddy-decoy" => print!("{}", caddy_decoy_config(&selection(&args))),
        "dns" => {
            let format = args.get(1).map(|s| s.as_str()).unwrap_or("hosts");
            let cats: Vec<&str> = args.iter().skip(2).map(|s| s.as_str()).collect();
            print!("{}", dns_blocklist(format, &cats));
        }
        "check-ua" => {
            let ua = args.get(1).cloned().unwrap_or_default();
            match match_user_agent(&ua) {
                Some(c) => println!("{} - {} ({}) - {}", c.token, c.operator, c.category.label(), c.note),
                None => println!("No known AI crawler matched. That does not prove it is human: user-agents can be spoofed."),
            }
        }
        "analyse" => {
            let path = args.get(1).cloned().unwrap_or_else(|| "-".into());
            let text = if path == "-" {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s).expect("read stdin");
                s
            } else {
                std::fs::read_to_string(&path).unwrap_or_else(|e| {
                    eprintln!("Cannot read {path}: {e}");
                    std::process::exit(1);
                })
            };
            print!("{}", analyse_logs(&text).to_text());
        }
        _ => usage(),
    }
}
