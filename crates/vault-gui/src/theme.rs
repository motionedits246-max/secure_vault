//! Obsidian Glass design tokens, font loader, and procedural VaultGuard window icon.
//! Inspired by high-contrast dark obsidian rounded cards, crisp white/glass pill controls,
//! emerald tinted verification badges, and animated loading shimmers.

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, IconData, Rounding, Stroke, Vec2};
use std::sync::Arc;

pub struct Palette;

impl Palette {
    // Deep matte obsidian base canvas
    pub const BG_BASE: Color32 = Color32::from_rgb(10, 11, 14);
    pub const BG_TOP_BAR: Color32 = Color32::from_rgba_premultiplied(13, 14, 19, 226);

    // Subtle atmospheric glow orbs (premultiplied RGBA for exact glass depth)
    pub const GLOW_BLUE: Color32 = Color32::from_rgba_premultiplied(6, 16, 33, 42);
    pub const GLOW_EMERALD: Color32 = Color32::from_rgba_premultiplied(3, 17, 11, 30);

    // Translucent charcoal glass card surfaces (matching ref card aesthetic)
    pub const GLASS_CARD: Color32 = Color32::from_rgba_premultiplied(23, 24, 28, 224);
    pub const GLASS_CARD_SOFT: Color32 = Color32::from_rgba_premultiplied(16, 17, 20, 214);
    pub const GLASS_INPUT: Color32 = Color32::from_rgba_premultiplied(12, 13, 16, 232);

    // Signature full-pill controls (exact premultiplied white alpha)
    pub const PILL_BG: Color32 = Color32::from_rgba_premultiplied(22, 22, 22, 22);
    pub const PILL_BG_HOVER: Color32 = Color32::from_rgba_premultiplied(38, 38, 38, 38);
    pub const PILL_BG_ACTIVE: Color32 = Color32::from_rgba_premultiplied(52, 52, 52, 52);

    // High-contrast primary white pill CTA (matching ref Subscribe button)
    pub const PRIMARY_WHITE: Color32 = Color32::from_rgb(241, 242, 244);
    pub const PRIMARY_WHITE_HOVER: Color32 = Color32::from_rgb(255, 255, 255);
    pub const PRIMARY_DARK_TEXT: Color32 = Color32::from_rgb(13, 14, 17);

    // Crisp hairline borders & specular top rim highlights
    pub const BORDER_SUBTLE: Color32 = Color32::from_rgba_premultiplied(20, 20, 20, 20);
    pub const BORDER_SPECULAR: Color32 = Color32::from_rgba_premultiplied(42, 42, 42, 42);
    pub const BORDER_FOCUS: Color32 = Color32::from_rgba_premultiplied(70, 120, 181, 185);
    #[allow(dead_code)]
    pub const DIVIDER: Color32 = Color32::from_rgba_premultiplied(26, 26, 26, 26);

    // High-contrast accessible typography (> 4.5:1)
    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(244, 245, 247);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(156, 162, 173);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(118, 124, 136);

    // Semantic status tints (matching ref emerald icon badge!)
    pub const GREEN_FG: Color32 = Color32::from_rgb(52, 211, 126);
    pub const GREEN_BG: Color32 = Color32::from_rgb(8, 43, 25);
    pub const GREEN_PILL: Color32 = Color32::from_rgba_premultiplied(13, 56, 33, 210);

    pub const RED_FG: Color32 = Color32::from_rgb(248, 113, 113);
    pub const RED_BG: Color32 = Color32::from_rgb(52, 16, 20);
    pub const RED_PILL: Color32 = Color32::from_rgba_premultiplied(64, 17, 22, 220);

    pub const AMBER_FG: Color32 = Color32::from_rgb(251, 191, 36);
    pub const AMBER_BG: Color32 = Color32::from_rgb(48, 34, 9);

    pub const BLUE_FG: Color32 = Color32::from_rgb(96, 165, 250);
    pub const BLUE_BG: Color32 = Color32::from_rgb(14, 33, 62);

    // Skeleton shimmer colors (matching ref loading bars)
    pub const SKELETON_BASE: Color32 = Color32::from_rgb(30, 32, 37);
    pub const SKELETON_HIGHLIGHT: Color32 = Color32::from_rgb(52, 55, 64);

    pub const CARD_ROUNDING: f32 = 20.0;
    pub const BADGE_ROUNDING: f32 = 14.0;
    pub const INPUT_ROUNDING: f32 = 12.0;
    pub const PILL_ROUNDING: f32 = 999.0;
}

pub fn apply_theme(ctx: &egui::Context) {
    load_system_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.spacing.window_margin = egui::Margin::same(16.0);
    style.spacing.interact_size = Vec2::new(36.0, 34.0);

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(Palette::TEXT_PRIMARY);
    v.panel_fill = Palette::BG_BASE;
    v.window_fill = Palette::GLASS_CARD;
    v.extreme_bg_color = Palette::GLASS_INPUT;
    v.faint_bg_color = Color32::from_rgba_unmultiplied(255, 255, 255, 8);
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(96, 165, 250, 85);
    v.selection.stroke = Stroke::new(1.0, Palette::BLUE_FG);

    v.widgets.noninteractive.bg_fill = Palette::GLASS_CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Palette::BORDER_SUBTLE);
    v.widgets.noninteractive.rounding = Rounding::same(Palette::INPUT_ROUNDING);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Palette::TEXT_SECONDARY);

    v.widgets.inactive.bg_fill = Palette::PILL_BG;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, Palette::BORDER_SUBTLE);
    v.widgets.inactive.rounding = Rounding::same(Palette::PILL_ROUNDING);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, Palette::TEXT_PRIMARY);

    v.widgets.hovered.bg_fill = Palette::PILL_BG_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, Palette::BORDER_SPECULAR);
    v.widgets.hovered.rounding = Rounding::same(Palette::PILL_ROUNDING);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);

    v.widgets.active.bg_fill = Palette::PILL_BG_ACTIVE;
    v.widgets.active.bg_stroke = Stroke::new(1.0, Palette::BORDER_FOCUS);
    v.widgets.active.rounding = Rounding::same(Palette::PILL_ROUNDING);
    v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);

    v.window_rounding = Rounding::same(Palette::CARD_ROUNDING);
    v.menu_rounding = Rounding::same(14.0);
    style.visuals = v;
    ctx.set_style(style);
}

fn load_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        ("segoe_ui", r"C:\Windows\Fonts\segoeui.ttf"),
        ("segoe_ui_bold", r"C:\Windows\Fonts\segoeuib.ttf"),
    ];
    let mut loaded_regular = false;
    for (name, path) in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.to_string(), FontData::from_owned(bytes));
            if name == "segoe_ui" {
                fonts
                    .families
                    .entry(FontFamily::Proportional)
                    .or_default()
                    .insert(0, name.to_string());
                loaded_regular = true;
            }
        }
    }
    if loaded_regular {
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\CascadiaMono.ttf")
            .or_else(|_| std::fs::read(r"C:\Windows\Fonts\consola.ttf"))
        {
            fonts
                .font_data
                .insert("win_mono".to_string(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "win_mono".to_string());
        }
        ctx.set_fonts(fonts);
    }
}

/// Draw ambient soft obsidian radial glows behind glass surfaces (cheap 3-circle backdrop).
pub fn paint_ambient_backdrop(ctx: &egui::Context) {
    let rect = ctx.screen_rect();
    let p = ctx.layer_painter(egui::LayerId::background());
    p.rect_filled(rect, Rounding::ZERO, Palette::BG_BASE);

    // Soft diffused upper-left blue aura & lower-right emerald aura for glass depth
    let top_left = egui::pos2(rect.left() + rect.width() * 0.16, rect.top() + rect.height() * 0.12);
    let bot_right = egui::pos2(rect.right() - rect.width() * 0.14, rect.bottom() - rect.height() * 0.18);

    for (center, radius, base_col) in [
        (top_left, rect.width() * 0.42, Palette::GLOW_BLUE),
        (bot_right, rect.width() * 0.36, Palette::GLOW_EMERALD),
    ] {
        for step in (1..=4).rev() {
            let frac = step as f32 / 4.0;
            let k = 1.0 - frac * 0.55;
            let c = Color32::from_rgba_premultiplied(
                (base_col.r() as f32 * k) as u8,
                (base_col.g() as f32 * k) as u8,
                (base_col.b() as f32 * k) as u8,
                (base_col.a() as f32 * k) as u8,
            );
            p.circle_filled(center, radius * frac, c);
        }
    }
}

/// Generates a crisp 32x32 RGBA Shield+Lock icon so Windows replaces the default eframe icon.
pub fn build_app_icon() -> Arc<IconData> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let dx = (x as f32 + 0.5) - 16.0;
            let dy = (y as f32 + 0.5) - 16.0;
            let r = (dx * dx + dy * dy).sqrt();
            // Rounded dark obsidian square badge with emerald border
            let ax = dx.abs();
            let ay = dy.abs();
            let corner = (ax - 9.0).max(0.0).hypot((ay - 9.0).max(0.0));
            let in_badge = (ax <= 14.5 && ay <= 14.5) && corner <= 5.5;
            if in_badge {
                let on_rim = corner >= 4.2 || (ax >= 13.3 && ay <= 9.0) || (ay >= 13.3 && ax <= 9.0);
                // Simple crisp emerald shield silhouette inside
                let ny = (y as f32 - 6.0) / 20.0;
                let nx = dx.abs();
                let shield_half_w = if ny < 0.45 { 7.2 } else { (1.0 - ny) * 13.0 };
                let in_shield = ny >= 0.0 && ny <= 1.0 && nx <= shield_half_w;
                let in_keyhole = (dx.abs() < 1.8 && y >= 15 && y <= 20) || (r < 2.5 && dy > -2.5 && dy < 1.5);

                let (rr, gg, bb, aa) = if in_keyhole && in_shield {
                    (8, 43, 25, 255)
                } else if in_shield {
                    (52, 211, 126, 255)
                } else if on_rim {
                    (52, 211, 126, 130)
                } else {
                    (12, 34, 24, 255)
                };
                rgba[idx] = rr;
                rgba[idx + 1] = gg;
                rgba[idx + 2] = bb;
                rgba[idx + 3] = aa;
            }
        }
    }
    Arc::new(IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    })
}
