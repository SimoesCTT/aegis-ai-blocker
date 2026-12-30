use aegis_core::*;
use std::io::Read;

fn usage() {
    println!(
        "Aegis 1.1.4 - all-in-one AI blocker (OLYSSIPO)\n\
         Usage:\n  aegis list\n  \
         aegis robots|nginx|apache|caddy|cloudflare [--allow=training,search,user-fetch]\n  \
         aegis check-ua \"<user-agent>\"\n  \
         aegis analyse <access.log>   (or - for stdin)\n  aegis dns hosts|dnsmasq|pihole|adguard [category...]\n  aegis decoy <site-seed> [path]   (decoy page for intruders)\n  aegis decoy-robots <site-seed>\n  aegis nginx-decoy|apache-decoy|caddy-decoy [--all]\n  aegis licence-issue <secret> <site|catalogue|enterprise> <domain> <days>\n  aegis licence-verify <secret> <key> <domain>\n  aegis licence-manifest <domain> <portal-url> <contact-email>\n  \
         aegis incidents-from-log <access.log> <domain> [owner] [contact] [site-seed]\n  \
         aegis evidence-pack <incident.json|-> <outdir> [seq] [issue-date] [pay-link] [prev-hash] [multiplier]\n  \
         aegis evidence-verify <evidence.json>   (recompute hash chain)\n\
         Phase 3: intruders get the decoy, the evidence, and the invoice.\n\
         Packs/invoices/drafts are QUEUED for owner approval, never auto-sent.\n\
         Default policy blocks every category: training, search, user-fetch.\n\
         The owner opens a category only by choice, e.g. --allow=user-fetch\n\
         lets assistant-sent visitors in while training stays blocked.\n\
         robots.txt is voluntary; server rules\n\
         enforce at your edge. No tool blocks a determined scraper perfectly."
    );
}

fn selection(args: &[String]) -> Vec<&'static Crawler> {
    // Owner switch: --allow=search,user-fetch / --allow-search / --allow-fetch
    let mut policy = OwnerPolicy::default();
    let mut used = false;
    for a in args {
        if let Some(list) = a.strip_prefix("--allow=") {
            for name in list.split(',') {
                if let Some(c) = Category::parse(name.trim()) { policy.allow(c); used = true; }
            }
        } else if a == "--allow-training" { policy.allow(Category::Training); used = true; }
        else if a == "--allow-search" { policy.allow(Category::Search); used = true; }
        else if a == "--allow-fetch" || a == "--allow-user-fetch" { policy.allow(Category::UserFetch); used = true; }
    }
    if used { return policy.selected(); }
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
        "licence-issue" => {
            let secret = args.get(1).cloned().unwrap_or_default();
            let tier = args.get(2).cloned().unwrap_or_default();
            let site = args.get(3).cloned().unwrap_or_default();
            let days: u64 = args.get(4).and_then(|d| d.parse().ok()).unwrap_or(365);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            match issue_licence_key(&secret, &tier, &site, now + days * 86400) {
                Some(k) => println!("{k}"),
                None => { eprintln!("Unknown tier or empty secret. Tiers: site, catalogue, enterprise."); std::process::exit(1); }
            }
        }
        "licence-verify" => {
            let secret = args.get(1).cloned().unwrap_or_default();
            let key = args.get(2).cloned().unwrap_or_default();
            let site = args.get(3).cloned().unwrap_or_default();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            match verify_licence_key(&secret, &key, &site, now) {
                Some(t) => println!("VALID licence, tier: {t}"),
                None => { println!("INVALID licence key (forged, expired, or wrong site)."); std::process::exit(1); }
            }
        }
        "licence-manifest" => {
            let site = args.get(1).cloned().unwrap_or_else(|| "example.com".into());
            let portal = args.get(2).cloned().unwrap_or_else(|| "https://simoesctt.github.io/aegis-ai-blocker/licence.html".into());
            let contact = args.get(3).cloned().unwrap_or_else(|| "amexsimoes@gmail.com".into());
            print!("{}", licence_manifest(&site, &portal, &contact));
        }

        "incidents-from-log" => {
            let path = args.get(1).cloned().unwrap_or_else(|| "-".into());
            let site = args.get(2).cloned().unwrap_or_else(|| "example.com".into());
            let owner = args.get(3).cloned().unwrap_or_else(|| "Americo Simoes (OLYSSIPO)".into());
            let contact = args.get(4).cloned().unwrap_or_else(|| "amexsimoes@gmail.com".into());
            let seed = args.get(5).cloned().unwrap_or_else(|| site.clone());
            let text = if path == "-" {
                let mut t = String::new();
                std::io::stdin().read_to_string(&mut t).expect("read stdin");
                t
            } else {
                std::fs::read_to_string(&path).unwrap_or_else(|e| { eprintln!("Cannot read {path}: {e}"); std::process::exit(1); })
            };
            for inc in incidents_from_log(&text, &site, &owner, &contact, &seed) {
                println!("{}", incident_to_json(&inc));
            }
        }
        "evidence-pack" => {
            // Generates evidence.json/html, invoice.json/html/txt,
            // email-draft.txt, small-claims.txt, STATUS.txt (pending approval).
            let src = args.get(1).cloned().unwrap_or_else(|| "-".into());
            let outdir = args.get(2).cloned().unwrap_or_else(|| "aegis-evidence".into());
            let seq: u32 = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(1);
            let issue = args.get(4).cloned().unwrap_or_else(|| "2026-12-27".into());
            let pay_link = args.get(5).cloned().unwrap_or_default();
            let prev = args.get(6).cloned().unwrap_or_else(|| "GENESIS".into());
            let mult: u32 = args.get(7).and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_SETTLEMENT_MULTIPLIER);
            let text = if src == "-" {
                let mut t = String::new();
                std::io::stdin().read_to_string(&mut t).expect("read stdin");
                t
            } else {
                std::fs::read_to_string(&src).unwrap_or_else(|e| { eprintln!("Cannot read {src}: {e}"); std::process::exit(1); })
            };
            let inc = incident_from_json(&text);
            let Some(pack) = evidence_pack(&inc, &prev, mult) else {
                eprintln!("Unknown tier '{}'. Tiers with prices: site (US$99), catalogue (US$999).", inc.tier);
                std::process::exit(1);
            };
            let inv = invoice(&inc, &pack, seq, &issue, &pay_link);
            let draft = email_draft(&inc, &pack, &inv);
            std::fs::create_dir_all(&outdir).unwrap_or_else(|e| { eprintln!("Cannot create {outdir}: {e}"); std::process::exit(1); });
            let files: [(&str, &str); 7] = [
                ("evidence.json", &pack.json), ("evidence.html", &pack.html),
                ("invoice.json", &inv.json), ("invoice.html", &inv.html),
                ("invoice.txt", &inv.text), ("email-draft.txt", &draft),
                ("small-claims.txt", &pack.small_claims),
            ];
            for (name, body) in files {
                std::fs::write(format!("{outdir}/{name}"), body)
                    .unwrap_or_else(|e| { eprintln!("Cannot write {outdir}/{name}: {e}"); std::process::exit(1); });
            }
            std::fs::write(format!("{outdir}/STATUS.txt"),
                "PENDING_OWNER_APPROVAL\nGenerated automatically by Aegis Phase 3. \
                 Nothing has been sent. A legal claim is never auto-sent without \
                 the owner's explicit yes; approval is one tap, then send the \
                 draft email with evidence + invoice attached.\n")
                .expect("write STATUS");
            println!("Evidence pack + invoice {} (US${}, due {}) written to {outdir}/", inv.number, inv.total_usd, inv.due_date);
            println!("Operator: {} (identity confidence: {})", pack.identification.operator.clone().unwrap_or_else(|| "Unidentified".into()), pack.identification.identity_confidence.label());
            println!("Evidence hash: {}", pack.hash);
            println!("STATUS: PENDING_OWNER_APPROVAL — nothing sent.");
        }
        "evidence-verify" => {
            let path = args.get(1).cloned().unwrap_or_default();
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| { eprintln!("Cannot read {path}: {e}"); std::process::exit(1); });
            // Recompute from the stored canonical string + prev_hash.
            let extract = |key: &str| -> String {
                let pat = format!("\"{key}\": \"");
                text.find(&pat).map(|pos| {
                    let rest = &text[pos + pat.len()..];
                    let mut out = String::new();
                    let mut chars = rest.chars();
                    while let Some(c) = chars.next() {
                        match c {
                            '"' => break,
                            '\\' => match chars.next() { Some('n') => out.push('\n'), Some(o) => out.push(o), None => break },
                            c => out.push(c),
                        }
                    }
                    out
                }).unwrap_or_default()
            };
            let prev = extract("prev_hash");
            let canonical = extract("canonical");
            let claimed = extract("hash");
            // sha256 is internal; verify via a synthetic incident is not
            // possible, so compare through evidence_hash on parsed fields:
            let inc = incident_from_json(&text);
            let recomputed = evidence_hash(&prev, &inc);
            if recomputed == claimed && incident_canonical(&inc) == canonical {
                println!("VALID hash chain: {claimed}");
            } else {
                println!("INVALID: claimed {claimed}, recomputed {recomputed}. Evidence may have been altered.");
                std::process::exit(1);
            }
        }
        _ => usage(),
    }
}
