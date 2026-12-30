use aegis_core::*;
use eframe::egui;

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Rules,
    Crawlers,
    Logs,
}

struct App {
    tab: Tab,
    block_training: bool,
    block_search: bool,
    block_fetch: bool,
    output: String,
    log_text: String,
    ua_check: String,
    ua_result: String,
}

impl Default for App {
    fn default() -> Self {
        Self {
            tab: Tab::Rules,
            block_training: true,
            block_search: true,
            block_fetch: true,
            output: String::new(),
            log_text: String::new(),
            ua_check: String::new(),
            ua_result: String::new(),
        }
    }
}

impl App {
    fn selected(&self) -> Vec<&'static Crawler> {
        let mut cats = vec![Category::ControlToken];
        if self.block_training {
            cats.push(Category::Training);
        }
        if self.block_search {
            cats.push(Category::Search);
        }
        if self.block_fetch {
            cats.push(Category::UserFetch);
        }
        crawlers_in(&cats)
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show_inside(ui, |ui| {
            ui.heading("Aegis - All-in-One AI Blocker");
            ui.label("Block AI training crawlers, generate server rules, and see who is scraping you. Intruders get the decoy, the evidence, and the invoice. Fully offline.");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Rules, "Generate rules");
                ui.selectable_value(&mut self.tab, Tab::Crawlers, "Known crawlers");
                ui.selectable_value(&mut self.tab, Tab::Logs, "Analyse logs");
            });
            ui.separator();
            match self.tab {
                Tab::Rules => {
                    ui.checkbox(&mut self.block_training, "Block training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider...)");
                    ui.checkbox(&mut self.block_search, "Block AI search crawlers (uncheck to allow citations)");
                    ui.checkbox(&mut self.block_fetch, "Block user-fetch agents (uncheck to allow assistant-sent visitors)");
                    ui.horizontal(|ui| {
                        if ui.button("robots.txt").clicked() {
                            self.output = robots_txt(&self.selected());
                        }
                        if ui.button("nginx").clicked() {
                            self.output = nginx_config(&self.selected());
                        }
                        if ui.button("Apache").clicked() {
                            self.output = apache_config(&self.selected());
                        }
                        if ui.button("Caddy").clicked() {
                            self.output = caddy_config(&self.selected());
                        }
                        if ui.button("Cloudflare Worker").clicked() {
                            self.output = cloudflare_worker(&self.selected());
                        }
                        if ui.button("Decoy page").clicked() {
                            self.output = decoy_article("mysite", "/");
                        }
                        if ui.button("nginx decoy").clicked() {
                            self.output = nginx_decoy_config(&self.selected());
                        }
                        if ui.button("DNS hosts list").clicked() {
                            self.output = dns_blocklist("hosts", &[]);
                        }
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(self.output.clone());
                        }
                    });
                    ui.label("Honest limit: robots.txt is voluntary. Server rules enforce at your edge, but a scraper spoofing a browser user-agent can still get through.");
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(&mut self.output).desired_width(f32::INFINITY).code_editor());
                    });
                }
                Tab::Crawlers => {
                    ui.horizontal(|ui| {
                        ui.label("Check a user-agent:");
                        ui.text_edit_singleline(&mut self.ua_check);
                        if ui.button("Check").clicked() {
                            self.ua_result = match match_user_agent(&self.ua_check) {
                                Some(c) => format!("{} - {} ({}) - {}", c.token, c.operator, c.category.label(), c.note),
                                None => "No known AI crawler matched. User-agents can be spoofed.".into(),
                            };
                        }
                    });
                    ui.label(&self.ua_result);
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for c in CRAWLERS {
                            ui.label(format!(
                                "{}  |  {}  |  {}  |  robots: {}  |  {}",
                                c.token,
                                c.operator,
                                c.category.label(),
                                if c.honours_robots { "honours" } else { "may ignore" },
                                c.note
                            ));
                        }
                    });
                }
                Tab::Logs => {
                    ui.label("Paste Apache/Nginx combined-format access log lines, then analyse:");
                    ui.add(egui::TextEdit::multiline(&mut self.log_text).desired_rows(8).desired_width(f32::INFINITY).code_editor());
                    ui.horizontal(|ui| {
                        if ui.button("Analyse").clicked() {
                            self.output = analyse_logs(&self.log_text).to_text();
                        }
                        if ui.button("Phase 3: evidence + invoice (first intruder)").clicked() {
                            // Intruders get the decoy, the evidence, and the invoice.
                            // Generated here for review; queued for owner approval,
                            // never auto-sent.
                            let incs = incidents_from_log(&self.log_text, "example.com",
                                "Americo Simoes (OLYSSIPO)", "amexsimoes@gmail.com", "example.com");
                            self.output = match incs.first() {
                                Some(inc) => match evidence_pack(inc, "GENESIS", DEFAULT_SETTLEMENT_MULTIPLIER) {
                                    Some(pack) => {
                                        let inv = invoice(inc, &pack, 1, "2026-12-27", "");
                                        format!("{}\n{}\n{}", inv.text, pack.small_claims, email_draft(inc, &pack, &inv))
                                    }
                                    None => "Unknown tier.".into(),
                                },
                                None => "No invoiceable intruder in this log (known AI crawler or trap hit). Humans and robots.txt fetches are ignored.".into(),
                            };
                        }
                    });
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(&mut self.output).desired_width(f32::INFINITY).code_editor());
                    });
                }
            }
        });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 720.0])
            .with_title("Aegis - All-in-One AI Blocker"),
        ..Default::default()
    };
    eframe::run_native("Aegis", options, Box::new(|_cc| Ok(Box::new(App::default()))))
}
