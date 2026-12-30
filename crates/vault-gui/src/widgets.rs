//! Reusable Obsidian Glass UI widgets implementing every reference pattern:
//! - Rounded translucent charcoal glass cards with 1px specular rim
//! - Tinted rounded-square Lucide icon badges & hero status cards ("Verification complete!")
//! - High-contrast signature white pills + dark translucent glass pills + circular icon buttons
//! - Segmented pill capsules with vertical hairline dividers
//! - Animated skeleton shimmer loading rows (zero idle wakeups when inactive!)

use crate::icons::{self, LucideIcon};
use crate::theme::Palette;
use eframe::egui::{
    self, pos2, Align2, Color32, FontId, Frame, Margin, Rect, Response, RichText, Rounding, Sense,
    Stroke, TextEdit, Ui, Vec2,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PillStyle {
    PrimaryWhite,
    Glass,
    Danger,
    Success,
}

/// Translucent obsidian glass card with crisp 1px specular border and generous padding.
pub fn glass_card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let inner = Frame::none()
        .fill(Palette::GLASS_CARD)
        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
        .rounding(Rounding::same(Palette::CARD_ROUNDING))
        .inner_margin(Margin::symmetric(20.0, 18.0))
        .show(ui, add_contents);

    // Subtle specular top highlight line for authentic frosted glass rim feel
    let r = inner.response.rect;
    let p = ui.painter();
    p.line_segment(
        [
            pos2(r.left() + 22.0, r.top() + 0.5),
            pos2(r.right() - 22.0, r.top() + 0.5),
        ],
        Stroke::new(1.0, Palette::BORDER_SPECULAR),
    );
    inner.inner
}

/// Rounded-square tinted icon badge (matches the emerald checkmark badge in ref image 1).
pub fn paint_icon_badge(ui: &mut Ui, icon: LucideIcon, fg: Color32, bg: Color32, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let rounding = Rounding::same((size * 0.28).clamp(8.0, 16.0));
    ui.painter().rect_filled(rect, rounding, bg);
    ui.painter().rect_stroke(
        rect,
        rounding,
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 45)),
    );
    icons::draw(ui.painter(), rect.center(), size * 0.52, icon, fg);
    resp
}

/// Hero status card matching ref image 1 ("Verification complete!" layout).
pub fn status_hero_card(
    ui: &mut Ui,
    icon: LucideIcon,
    fg: Color32,
    bg: Color32,
    title: &str,
    subtitle: &str,
) {
    glass_card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        paint_icon_badge(ui, icon, fg, bg, 54.0);
        ui.add_space(6.0);
        ui.label(RichText::new(title).size(20.0).strong().color(Palette::TEXT_PRIMARY));
        ui.label(RichText::new(subtitle).size(13.5).color(Palette::TEXT_SECONDARY));
    });
}

/// Full-pill button (`999px` radius) with crisp Lucide icon and smooth hover animation.
pub fn pill_button(
    ui: &mut Ui,
    icon: Option<LucideIcon>,
    label: &str,
    style: PillStyle,
    enabled: bool,
) -> Response {
    let font = FontId::proportional(13.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font.clone(), Palette::TEXT_PRIMARY);
    let icon_space = if icon.is_some() { 22.0 } else { 0.0 };
    let desired = Vec2::new(galley.size().x + icon_space + 30.0, 36.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(desired, sense);

    let hover_t = ui.ctx().animate_bool_with_time(
        resp.id.with("hov"),
        enabled && (resp.hovered() || resp.has_focus()),
        0.14,
    );

    let (base_bg, hover_bg, fg, border) = match style {
        PillStyle::PrimaryWhite => (
            Palette::PRIMARY_WHITE,
            Palette::PRIMARY_WHITE_HOVER,
            Palette::PRIMARY_DARK_TEXT,
            Color32::TRANSPARENT,
        ),
        PillStyle::Glass => (
            Palette::PILL_BG,
            Palette::PILL_BG_HOVER,
            Palette::TEXT_PRIMARY,
            Palette::BORDER_SUBTLE,
        ),
        PillStyle::Danger => (
            Palette::RED_PILL,
            Color32::from_rgba_unmultiplied(104, 26, 32, 238),
            Palette::RED_FG,
            Color32::from_rgba_unmultiplied(248, 113, 113, 60),
        ),
        PillStyle::Success => (
            Palette::GREEN_PILL,
            Color32::from_rgba_unmultiplied(20, 88, 52, 238),
            Palette::GREEN_FG,
            Color32::from_rgba_unmultiplied(52, 211, 126, 60),
        ),
    };

    let bg = lerp_color(base_bg, hover_bg, hover_t);
    let (draw_bg, draw_fg) = if enabled {
        (bg, fg)
    } else {
        (Color32::from_rgba_unmultiplied(255, 255, 255, 10), Palette::TEXT_MUTED)
    };

    let rounding = Rounding::same(Palette::PILL_ROUNDING);
    let p = ui.painter();
    p.rect_filled(rect, rounding, draw_bg);
    if border != Color32::TRANSPARENT {
        p.rect_stroke(rect, rounding, Stroke::new(1.0, border));
    }

    let content_w = galley.size().x + icon_space;
    let start_x = rect.center().x - content_w * 0.5;
    if let Some(ic) = icon {
        icons::draw(p, pos2(start_x + 8.0, rect.center().y), 15.5, ic, draw_fg);
    }
    p.text(
        pos2(start_x + icon_space, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        draw_fg,
    );
    resp
}

/// Circular translucent icon-only pill button (matching ref image 2 Share/Download/More row).
pub fn circle_icon_button(ui: &mut Ui, icon: LucideIcon, tooltip: &str, danger: bool) -> Response {
    let size = 36.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("chov"), resp.hovered(), 0.14);

    let (base, hover, fg) = if danger {
        (Palette::RED_PILL, Color32::from_rgb(92, 24, 30), Palette::RED_FG)
    } else {
        (Palette::PILL_BG, Palette::PILL_BG_HOVER, Palette::TEXT_PRIMARY)
    };
    let p = ui.painter();
    p.circle_filled(rect.center(), size * 0.5, lerp_color(base, hover, hover_t));
    p.circle_stroke(rect.center(), size * 0.5, Stroke::new(1.0, Palette::BORDER_SUBTLE));
    icons::draw(p, rect.center(), 16.0, icon, fg);
    resp.on_hover_text(tooltip)
}

/// Small inline semantic status pill (e.g. `ZERO PORTS`, `MODE B`, `CRITICAL`).
pub fn status_pill(ui: &mut Ui, icon: Option<LucideIcon>, text: &str, fg: Color32, bg: Color32) {
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font.clone(), fg);
    let icon_w = if icon.is_some() { 16.0 } else { 0.0 };
    let desired = Vec2::new(galley.size().x + icon_w + 18.0, 24.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(Palette::PILL_ROUNDING), bg);
    p.rect_stroke(
        rect,
        Rounding::same(Palette::PILL_ROUNDING),
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 46)),
    );
    let start_x = rect.center().x - (galley.size().x + icon_w) * 0.5;
    if let Some(ic) = icon {
        icons::draw(p, pos2(start_x + 6.0, rect.center().y), 12.0, ic, fg);
    }
    p.text(pos2(start_x + icon_w, rect.center().y), Align2::LEFT_CENTER, text, font, fg);
}

/// Segmented glass pill capsule with smooth animated sliding active highlight.
pub fn segmented_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: &str,
    items: &[(T, LucideIcon, &str)],
    current: &mut T,
) {
    let active_idx = items.iter().position(|(v, _, _)| *v == *current).unwrap_or(0);
    let tab_w = 152.0;
    let tab_h = 38.0;
    let pad = 4.0;
    let total_w = tab_w * items.len() as f32 + pad * 2.0;
    let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(total_w, tab_h + pad * 2.0), Sense::hover());
    let p = ui.painter();

    // Outer translucent pill track
    p.rect_filled(bar_rect, Rounding::same(Palette::PILL_ROUNDING), Palette::GLASS_CARD_SOFT);
    p.rect_stroke(
        bar_rect,
        Rounding::same(Palette::PILL_ROUNDING),
        Stroke::new(1.0, Palette::BORDER_SUBTLE),
    );

    // Smooth animated sliding pill indicator
    let anim_x = ui.ctx().animate_value_with_time(
        egui::Id::new(id_salt).with("slide"),
        active_idx as f32,
        0.18,
    );
    let pill_rect = Rect::from_min_size(
        pos2(bar_rect.left() + pad + anim_x * tab_w, bar_rect.top() + pad),
        Vec2::new(tab_w, tab_h),
    );
    p.rect_filled(pill_rect, Rounding::same(Palette::PILL_ROUNDING), Palette::PRIMARY_WHITE);

    for (i, (val, icon, label)) in items.iter().enumerate() {
        let cell = Rect::from_min_size(
            pos2(bar_rect.left() + pad + i as f32 * tab_w, bar_rect.top() + pad),
            Vec2::new(tab_w, tab_h),
        );
        let resp = ui.interact(cell, egui::Id::new(id_salt).with(i), Sense::click());
        if resp.clicked() {
            *current = *val;
        }
        let is_selected = *val == *current;
        let fg = if is_selected {
            Palette::PRIMARY_DARK_TEXT
        } else if resp.hovered() {
            Palette::TEXT_PRIMARY
        } else {
            Palette::TEXT_SECONDARY
        };
        let font = FontId::proportional(13.0);
        let g = p.layout_no_wrap((*label).to_string(), font.clone(), fg);
        let cx = cell.center().x - (g.size().x + 20.0) * 0.5;
        icons::draw(p, pos2(cx + 7.5, cell.center().y), 14.5, *icon, fg);
        p.text(pos2(cx + 20.0, cell.center().y), Align2::LEFT_CENTER, *label, font, fg);
    }
}

/// Sleek rounded glass input box with Lucide icon prefix & optional password eye toggle.
pub fn glass_input(
    ui: &mut Ui,
    icon: LucideIcon,
    text: &mut String,
    hint: &str,
    width: f32,
    secret: bool,
    reveal_toggle: Option<&mut bool>,
) {
    let show_plain = !secret || reveal_toggle.as_deref().copied().unwrap_or(false);
    Frame::none()
        .fill(Palette::GLASS_INPUT)
        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
        .rounding(Rounding::same(Palette::INPUT_ROUNDING))
        .inner_margin(Margin::symmetric(10.0, 6.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                icons::draw(ui.painter(), ir.center(), 14.5, icon, Palette::TEXT_MUTED);
                let inner_w = if reveal_toggle.is_some() { width - 58.0 } else { width - 30.0 };
                ui.add(
                    TextEdit::singleline(text)
                        .hint_text(hint)
                        .password(!show_plain)
                        .frame(false)
                        .desired_width(inner_w.max(80.0)),
                );
                if let Some(flag) = reveal_toggle {
                    let (er, eresp) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
                    let ic = if *flag { LucideIcon::EyeOff } else { LucideIcon::Eye };
                    let col = if eresp.hovered() { Palette::TEXT_PRIMARY } else { Palette::TEXT_MUTED };
                    icons::draw(ui.painter(), er.center(), 14.5, ic, col);
                    if eresp.on_hover_text("Show / hide").clicked() {
                        *flag = !*flag;
                    }
                }
            });
        });
}

/// Animated rounded toggle switch matching modern obsidian glass controls.
pub fn glass_toggle(ui: &mut Ui, value: &mut bool, label: &str) -> Response {
    let resp = ui.horizontal(|ui| {
        let (rect, r) = ui.allocate_exact_size(Vec2::new(40.0, 22.0), Sense::click());
        if r.clicked() {
            *value = !*value;
        }
        let t = ui.ctx().animate_bool_with_time(r.id.with("tog"), *value, 0.14);
        let track = lerp_color(Palette::PILL_BG, Palette::GREEN_FG, t);
        ui.painter().rect_filled(rect, Rounding::same(999.0), track);
        let knob_x = rect.left() + 11.0 + t * 18.0;
        ui.painter().circle_filled(pos2(knob_x, rect.center().y), 8.0, Palette::PRIMARY_WHITE);
        ui.label(RichText::new(label).size(13.0).color(Palette::TEXT_PRIMARY));
        r
    });
    resp.inner
}

/// Exact loading skeleton shimmer rows matching ref image 5 (avatar circle + 3 bar lines + tags).
/// Only animates while actually mounted in the view!
pub fn skeleton_shimmer_list(ui: &mut Ui, rows: usize) {
    let t = ui.ctx().input(|i| i.time) as f32;
    let pulse = 0.5 + 0.5 * (t * 3.0).sin();
    let bar_col = lerp_color(Palette::SKELETON_BASE, Palette::SKELETON_HIGHLIGHT, pulse);

    glass_card(ui, |ui| {
        for r in 0..rows {
            ui.horizontal(|ui| {
                let (av, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                ui.painter().circle_filled(av.center(), 17.0, bar_col);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    let avail = (ui.available_width() - 16.0).max(120.0);
                    let (b1, _) = ui.allocate_exact_size(Vec2::new(avail * 0.34, 11.0), Sense::hover());
                    ui.painter().rect_filled(b1, Rounding::same(999.0), bar_col);
                    let (b2, _) = ui.allocate_exact_size(Vec2::new(avail * 0.94, 10.0), Sense::hover());
                    ui.painter().rect_filled(b2, Rounding::same(999.0), bar_col);
                    let (b3, _) = ui.allocate_exact_size(Vec2::new(avail * 0.72, 10.0), Sense::hover());
                    ui.painter().rect_filled(b3, Rounding::same(999.0), bar_col);
                });
            });
            if r + 1 < rows {
                ui.add_space(10.0);
            }
        }
    });
    // Smooth ~30 FPS battery-smart animation ONLY while skeleton is visible!
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    Color32::from_rgba_premultiplied(
        (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t) as u8,
        (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t) as u8,
        (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t) as u8,
        (a.a() as f32 + (b.a() as f32 - a.a() as f32) * t) as u8,
    )
}
