//! inspect-file versi desktop.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Button, CollapsingHeader, Color32, CornerRadius, FontData, FontDefinitions,
    FontFamily, FontId, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, vec2,
};
use inspect_file::analyze::inspect;
use inspect_file::report::{Block, Finding, Level, META_TITLE, Report, Row, SYSTEM_TITLE, Verdict};
use inspect_file::util::fmt_size;

const APP_NAME: &str = "inspect-file";
const BOLD: &str = "tebal";
/// Ukuran huruf isi laporan.
const BODY: f32 = 14.5;

fn main() {
    inspect_file::quiet_panics();
    let start = std::env::args_os().nth(1).map(PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([760.0, 720.0])
            .with_min_inner_size([440.0, 360.0])
            .with_drag_and_drop(true)
            .with_icon(icon()),
        centered: true,
        ..Default::default()
    };
    let result = eframe::run_native(
        APP_NAME,
        options,
        Box::new(|cc| {
            style(&cc.egui_ctx);
            let mut app = App::default();
            if let Some(path) = start {
                app.open(path, &cc.egui_ctx);
            }
            Ok(Box::new(app))
        }),
    );
    if let Err(e) = result {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title(APP_NAME)
            .set_description(format!("Tampilan gagal dibuka: {e}\n\nVersi terminal (inspect-file-cli) tetap bisa dipakai."))
            .show();
    }
}

#[derive(Default)]
enum State {
    #[default]
    Empty,
    Working { name: String, result: Receiver<Result<Report, String>> },
    Done(Box<Report>),
    Failed { name: String, reason: String },
}

#[derive(Default)]
struct App {
    state: State,
    copied: Option<Instant>,
    /// Banyaknya file yang diabaikan karena dijatuhkan bersamaan.
    ignored: usize,
    /// Nomor pemeriksaan, supaya laporan baru selalu tampil dari atas.
    round: u64,
    /// Bagian isi file yang sedang dibuka di panel samping.
    side: Option<usize>,
    /// Letak dan ukuran jendela sebelum dilebarkan, dan letak sesudahnya.
    narrow: Option<Narrow>,
}

struct Narrow {
    size: egui::Vec2,
    from: egui::Pos2,
    to: egui::Pos2,
}

impl App {
    /// Mulai pemeriksaan di latar belakang. Pemeriksaan sebelumnya, kalau ada, ditinggalkan.
    fn open(&mut self, path: PathBuf, ctx_ref: &egui::Context) {
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned();
        let name = inspect_file::util::clean(&name, 120);
        let (send, result) = channel();
        let ctx = ctx_ref.clone();
        std::thread::spawn(move || {
            let _ = send.send(inspect(&path));
            ctx.request_repaint();
        });
        self.show_side(None, ctx_ref);
        self.copied = None;
        self.ignored = 0;
        self.round += 1;
        self.state = State::Working { name, result };
    }

    /// Buka, ganti, atau tutup panel samping. Jendelanya melebar dua kali lipat selama terbuka.
    fn show_side(&mut self, side: Option<usize>, ctx: &egui::Context) {
        let was_open = self.side.is_some();
        self.side = side;
        if side.is_some() == was_open {
            return;
        }
        let window = ctx.input(|i| i.viewport().clone());
        let filled = window.maximized == Some(true) || window.fullscreen == Some(true);
        if side.is_none() {
            let Some(before) = self.narrow.take().filter(|_| !filled) else { return };
            // Tinggi yang diubah pengguna selama panel terbuka tetap dipakai.
            let height = window.inner_rect.map_or(before.size.y, |r| r.height());
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(before.size.x, height)));
            let moved = window.outer_rect.is_none_or(|r| (r.min - before.to).length() > 4.0);
            if !moved && before.from != before.to {
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(before.from));
            }
            return;
        }
        let (Some(inner), Some(outer)) = (window.inner_rect, window.outer_rect) else { return };
        if filled {
            return;
        }
        let border = outer.width() - inner.width();
        let screen = window.monitor_size.map_or(f32::INFINITY, |m| m.x);
        let width = (inner.width() * 2.0).min(screen - border);
        // Geser ke kiri kalau sisi kanannya akan keluar layar. Layar kedua dibiarkan apa adanya.
        let mut to = outer.min;
        if (0.0..screen).contains(&to.x) {
            to.x = to.x.min(screen - width - border).max(0.0);
        }
        self.narrow = Some(Narrow { size: inner.size(), from: outer.min, to });
        if to != outer.min {
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(to));
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(width, inner.height())));
    }

    fn pick(&mut self, ui: &Ui, frame: &eframe::Frame) {
        let dialog = rfd::FileDialog::new().set_title("Pilih file yang mau diperiksa").set_parent(frame);
        if let Some(path) = dialog.pick_file() {
            self.open(path, ui.ctx());
        }
    }

    fn receive(&mut self) {
        let State::Working { name, result } = &mut self.state else { return };
        let outcome = match result.try_recv() {
            Ok(outcome) => outcome,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("pemeriksaan berhenti mendadak".into()),
        };
        self.state = match outcome {
            Ok(report) => State::Done(Box::new(report)),
            Err(reason) => State::Failed { name: std::mem::take(name), reason },
        };
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        self.receive();
        let dropped = ui.input(|i| i.raw.dropped_files.clone());
        if let Some(first) = dropped.first() {
            self.open(first.path().to_path_buf(), ui.ctx());
            self.ignored = dropped.len() - 1;
        }
        let hovering = ui.input(|i| !i.raw.hovered_files.is_empty());

        let margin = Margin::symmetric(20, 12);
        let fill = ui.visuals().panel_fill;
        egui::Panel::top("atas").frame(Frame::new().fill(fill).inner_margin(margin)).show(ui, |ui| {
            self.toolbar(ui, frame);
        });
        // Pilihan baru diterapkan setelah semuanya digambar.
        let mut choice = self.side;
        if let State::Done(report) = &self.state
            && let Some(index) = self.side
            && let Some(block) = report.blocks.get(index)
        {
            let half = ui.available_width() / 2.0;
            let panel = egui::Panel::right("isi").exact_size(half).resizable(false);
            panel.frame(Frame::new().fill(fill).inner_margin(margin)).show(ui, |ui| {
                if show_side(ui, block, (self.round, index)) {
                    choice = None;
                }
            });
        }
        egui::CentralPanel::default().frame(Frame::new().fill(fill).inner_margin(margin)).show(ui, |ui| {
            if hovering {
                drop_zone(ui, "Lepaskan untuk memeriksa", true);
                return;
            }
            match &self.state {
                State::Empty => {
                    if drop_zone(ui, "Seret file ke sini", false) {
                        self.pick(ui, frame);
                    }
                }
                State::Working { name, .. } => {
                    ui.vertical_centered(|ui| {
                        ui.add_space(ui.available_height() * 0.35);
                        ui.spinner();
                        ui.add_space(8.0);
                        ui.label(format!("Memeriksa {name}…"));
                    });
                }
                State::Failed { name, reason } => {
                    ui.vertical_centered(|ui| {
                        ui.add_space(ui.available_height() * 0.3);
                        ui.label(bold("File tidak bisa dibaca", 20.0));
                        ui.add_space(6.0);
                        ui.label(format!("{name}: {reason}"));
                    });
                }
                State::Done(report) => {
                    let area = ScrollArea::vertical().id_salt(self.round).auto_shrink(false);
                    area.show(ui, |ui| {
                        // Sisakan ruang supaya bilah gulir tidak menimpa kartu.
                        Frame::new().inner_margin(Margin { right: 14, ..Margin::ZERO }).show(ui, |ui| {
                            if self.ignored > 0 {
                                ui.weak(format!(
                                    "Hanya file pertama yang diperiksa. {} file lain diabaikan.",
                                    self.ignored
                                ));
                                ui.add_space(6.0);
                            }
                            show_report(ui, report, &mut choice);
                        });
                    });
                }
            }
        });
        if choice != self.side {
            self.show_side(choice, ui.ctx());
        }
    }
}

impl App {
    fn toolbar(&mut self, ui: &mut Ui, frame: &eframe::Frame) {
        ui.horizontal(|ui| {
            ui.label(bold(APP_NAME, 20.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !matches!(self.state, State::Empty) && ui.button("Pilih file").clicked() {
                    self.pick(ui, frame);
                }
                let State::Done(report) = &self.state else { return };
                let fresh = self.copied.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                if ui.button(if fresh { "Tersalin" } else { "Salin laporan" }).clicked() {
                    ui.ctx().copy_text(report.to_text());
                    self.copied = Some(Instant::now());
                }
                if fresh {
                    ui.ctx().request_repaint_after(Duration::from_millis(300));
                }
            });
        });
    }
}

/// Area kosong untuk menjatuhkan file. Hasilnya benar kalau tombolnya diklik.
fn drop_zone(ui: &mut Ui, title: &str, active: bool) -> bool {
    let accent = ui.visuals().hyperlink_color;
    let color = if active { accent } else { ui.visuals().weak_text_color() };
    let rect = ui.available_rect_before_wrap().shrink(4.0);
    let corners =
        [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom(), rect.left_top()];
    ui.painter().extend(egui::Shape::dashed_line(&corners, Stroke::new(1.5, color), 8.0, 6.0));
    let mut clicked = false;
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 80.0).max(16.0));
        ui.label(bold(title, 24.0));
        ui.add_space(4.0);
        ui.label("Lihat isi dan tanda bahayanya sebelum kamu membukanya.");
        ui.add_space(14.0);
        if !active {
            let button = Button::new(bold("Pilih file", 15.0).color(Color32::WHITE))
                .fill(Color32::from_rgb(0x1F, 0x5F, 0xBF))
                .min_size(vec2(130.0, 36.0));
            clicked = ui.add(button).clicked();
            ui.add_space(14.0);
            ui.weak("File hanya dibaca di komputer ini. Tidak dijalankan dan tidak diunggah.");
            ui.weak("Untuk pintasan (.lnk), seret filenya. Jendela pilih file akan membuka tujuannya.");
            ui.weak("Tekan Ctrl dan + atau - untuk mengubah ukuran tulisan.");
        }
    });
    clicked
}

/// Panel samping berisi satu bagian isi file. Hasilnya benar kalau tombol tutup diklik.
fn show_side(ui: &mut Ui, block: &Block, id: (u64, usize)) -> bool {
    let mut close = ui.input(|i| i.key_pressed(egui::Key::Escape));
    ui.horizontal(|ui| {
        ui.label(bold(&block.title, 17.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            close |= ui.button("Tutup").clicked();
            if ui.button("Salin isi").clicked() {
                ui.ctx().copy_text(block.text.clone());
            }
        });
    });
    ui.add_space(8.0);
    ScrollArea::both().id_salt(id).auto_shrink(false).show(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(&block.text).monospace()).extend());
    });
    close
}

fn show_report(ui: &mut Ui, report: &Report, side: &mut Option<usize>) {
    let verdict = report.verdict();
    let color = verdict_color(verdict);
    Frame::new().fill(color).corner_radius(8).inner_margin(Margin::symmetric(18, 14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(bold(verdict.title(), 22.0).color(Color32::WHITE));
        ui.label(RichText::new(verdict.advice()).color(Color32::WHITE));
    });
    ui.add_space(12.0);
    ui.label(bold(&report.file_name, 17.0));
    ui.label(format!("{} · {}", report.kind, fmt_size(report.size)));

    if !report.blocks.is_empty() {
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            for (i, block) in report.blocks.iter().enumerate() {
                let open = *side == Some(i);
                let button = Button::new(format!("Lihat: {}", block.title)).selected(open);
                if ui.add(button).clicked() {
                    *side = (!open).then_some(i);
                }
            }
        });
    }

    heading(ui, "Asal-usul");
    show_origin(ui, report);

    heading(ui, "Temuan");
    if report.findings.is_empty() {
        ui.label("Tidak ada temuan.");
    }
    for finding in &report.findings {
        show_finding(ui, finding);
    }

    if !report.limits.is_empty() {
        heading(ui, "Tidak diperiksa");
        for limit in &report.limits {
            ui.label(format!("• {limit}"));
        }
    }

    heading(ui, "Rincian");
    show_rows(ui, META_TITLE, &report.meta, true);
    show_rows(ui, SYSTEM_TITLE, &report.system, true);
    for group in &report.groups {
        show_rows(ui, &group.title, &group.rows, false);
    }
    ui.add_space(16.0);
}

/// Empat jawaban utama, berjajar kalau jendelanya cukup lebar.
fn show_origin(ui: &mut Ui, report: &Report) {
    let origin = report.origin();
    let columns = if ui.available_width() > 1000.0 { 4 } else { 2 };
    let height = ui.fonts_mut(|f| f.row_height(&FontId::proportional(BODY))) * 3.5;
    for line in origin.chunks(columns) {
        ui.columns(columns, |cells| {
            for (ui, (label, value)) in cells.iter_mut().zip(line) {
                card(ui).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_min_height(height);
                    // Kolom egui meratakan teks kiri-kanan; susunan biasa lebih enak dibaca.
                    ui.vertical(|ui| {
                        ui.weak(*label);
                        ui.add(egui::Label::new(bold(value, 15.0)).wrap());
                    });
                });
            }
        });
        ui.add_space(6.0);
    }
}

/// Tabel nama dan nilai yang bisa dilipat. Hanya ringkasan kita sendiri yang boleh memuat tautan.
fn show_rows(ui: &mut Ui, title: &str, rows: &[Row], open: bool) {
    if rows.is_empty() {
        return;
    }
    let header = CollapsingHeader::new(RichText::new(title).strong()).id_salt(("tabel", title));
    header.default_open(open).show(ui, |ui| {
        let label_width = (ui.available_width() * 0.28).clamp(130.0, 260.0);
        for (i, (label, value)) in rows.iter().enumerate() {
            // Baris berselang-seling supaya mata mudah mengikuti nama ke nilainya.
            let fill = if i % 2 == 0 { ui.visuals().faint_bg_color } else { Color32::TRANSPARENT };
            let row = Frame::new().fill(fill).corner_radius(4).inner_margin(Margin::symmetric(8, 3));
            row.show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(label_width);
                        ui.add(egui::Label::new(RichText::new(label).weak()).wrap());
                    });
                    ui.vertical(|ui| {
                        if title == META_TITLE && label == "Tautan peta" {
                            ui.hyperlink_to("Buka titik ini di Google Maps", value).on_hover_text(
                                format!("Membuka peramban dan mengirim koordinatnya: {value}"),
                            );
                        } else {
                            ui.add(egui::Label::new(value).wrap());
                        }
                    });
                });
            });
        }
    });
    ui.add_space(8.0);
}

fn card(ui: &Ui) -> Frame {
    Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(6)
        .inner_margin(Margin::symmetric(14, 10))
}

fn show_finding(ui: &mut Ui, finding: &Finding) {
    let color = level_color(finding.level, ui.visuals().dark_mode);
    card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(bold(finding.level.label(), 14.0).color(color));
            ui.label(bold(&finding.title, 14.0));
        });
        ui.label(&finding.meaning);
        if !finding.evidence.is_empty() {
            ui.add_space(4.0);
        }
        for item in &finding.evidence {
            ui.add(egui::Label::new(RichText::new(item).monospace()).wrap());
        }
    });
    ui.add_space(6.0);
}

fn heading(ui: &mut Ui, text: &str) {
    ui.add_space(14.0);
    ui.label(bold(text, 16.0));
    ui.add_space(4.0);
}

fn bold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, FontFamily::Name(BOLD.into())))
}

fn verdict_color(verdict: Verdict) -> Color32 {
    match verdict {
        Verdict::Dangerous => Color32::from_rgb(0xB3, 0x26, 0x1E),
        Verdict::Caution => Color32::from_rgb(0x9A, 0x5B, 0x00),
        Verdict::Unchecked => Color32::from_rgb(0x4A, 0x55, 0x68),
        Verdict::NoSigns => Color32::from_rgb(0x1E, 0x6B, 0x52),
    }
}

fn level_color(level: Level, dark: bool) -> Color32 {
    let (light, on_dark) = match level {
        Level::Danger => (0xB3261E, 0xFF8A80),
        Level::Warning => (0x8A5200, 0xFFC266),
        Level::Privacy => (0x6A3FA0, 0xC9A7F5),
        Level::Info => (0x2A5DA8, 0x8FB8F5),
    };
    let [_, r, g, b] = u32::to_be_bytes(if dark { on_dark } else { light });
    Color32::from_rgb(r, g, b)
}

fn style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    // Huruf bawaan Windows dipakai kalau ada; selain itu tetap memakai bawaan egui.
    let folder = std::env::var_os("SystemRoot").map(|r| PathBuf::from(r).join("Fonts"));
    let mut load = |file: &str| -> Option<String> {
        let data = std::fs::read(folder.as_ref()?.join(file)).ok()?;
        fonts.font_data.insert(file.to_string(), FontData::from_owned(data).into());
        Some(file.to_string())
    };
    let (regular, semibold) = (load("segoeui.ttf"), load("seguisb.ttf"));
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    let with = |first: Option<String>| first.into_iter().chain(fallback.clone()).collect::<Vec<_>>();
    fonts.families.insert(FontFamily::Name(BOLD.into()), with(semibold));
    fonts.families.insert(FontFamily::Proportional, with(regular));
    ctx.set_fonts(fonts);
    // Warna teks bawaan egui terlalu redup untuk dibaca lama.
    for (theme, gray) in [(egui::Theme::Dark, 0xDE), (egui::Theme::Light, 0x24)] {
        ctx.style_mut_of(theme, |s| {
            s.visuals.widgets.noninteractive.fg_stroke.color = Color32::from_gray(gray);
            s.visuals.weak_text_alpha = 0.72;
        });
    }
    ctx.all_styles_mut(|s| {
        for (kind, font) in &mut s.text_styles {
            font.size = match kind {
                egui::TextStyle::Monospace => 12.5,
                egui::TextStyle::Heading => 20.0,
                _ => BODY,
            };
        }
        s.spacing.button_padding = vec2(12.0, 6.0);
        s.spacing.item_spacing = vec2(8.0, 4.0);
        for w in [&mut s.visuals.widgets.inactive, &mut s.visuals.widgets.hovered, &mut s.visuals.widgets.active] {
            w.corner_radius = CornerRadius::same(6);
        }
    });
}

/// Kaca pembesar sederhana, digambar langsung supaya tidak perlu berkas gambar.
fn icon() -> egui::IconData {
    const SIZE: usize = 64;
    let mut rgba = Vec::with_capacity(SIZE * SIZE * 4);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let ring = (((px - 26.0).powi(2) + (py - 26.0).powi(2)).sqrt() - 17.0).abs() - 4.0;
            // Jarak ke gagang: ruas garis dari (39, 39) ke (55, 55).
            let t = ((px - 39.0 + py - 39.0) / 32.0).clamp(0.0, 1.0);
            let (hx, hy) = (39.0 + 16.0 * t, 39.0 + 16.0 * t);
            let handle = ((px - hx).powi(2) + (py - hy).powi(2)).sqrt() - 5.0;
            let alpha = (0.5 - ring.min(handle)).clamp(0.0, 1.0);
            rgba.extend([0x1F, 0x5F, 0xBF, (alpha * 255.0) as u8]);
        }
    }
    egui::IconData { rgba, width: SIZE as u32, height: SIZE as u32 }
}
