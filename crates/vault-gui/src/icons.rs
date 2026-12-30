//! Procedural crisp Lucide-style vector icon renderer (`24x24` coordinate space).
//! Draws clean 2px rounded-cap strokes directly via `egui::Painter` — zero emojis,
//! zero blurry bitmaps, zero external font dependencies, razor-sharp at every DPI.

use eframe::egui::{pos2, Color32, Painter, Pos2, Rect, Rounding, Stroke, Vec2};
use std::f32::consts::{FRAC_PI_2, PI};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LucideIcon {
    ShieldCheck,
    ShieldAlert,
    Shield,
    Lock,
    Unlock,
    Scan,
    StopSquare,
    RefreshCw,
    KeyRound,
    Layers,
    Battery,
    Cpu,
    Moon,
    Monitor,
    FolderLock,
    FilePlus,
    FileText,
    Search,
    Download,
    Trash2,
    Eye,
    EyeOff,
    Check,
    Power,
    History,
    Sliders,
    Copy,
    AlertTriangle,
    Zap,
}

#[inline]
fn map(rect: Rect, x: f32, y: f32) -> Pos2 {
    pos2(
        rect.left() + (x / 24.0) * rect.width(),
        rect.top() + (y / 24.0) * rect.height(),
    )
}

#[inline]
fn seg(p: &Painter, rect: Rect, x1: f32, y1: f32, x2: f32, y2: f32, s: Stroke) {
    p.line_segment([map(rect, x1, y1), map(rect, x2, y2)], s);
}

fn poly(p: &Painter, rect: Rect, pts: &[(f32, f32)], s: Stroke, closed: bool) {
    let mapped: Vec<Pos2> = pts.iter().map(|&(x, y)| map(rect, x, y)).collect();
    if closed {
        p.add(eframe::egui::Shape::closed_line(mapped, s));
    } else {
        p.add(eframe::egui::Shape::line(mapped, s));
    }
}

fn arc(p: &Painter, rect: Rect, cx: f32, cy: f32, r: f32, start: f32, end: f32, s: Stroke) {
    let steps = 16;
    let pts: Vec<Pos2> = (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let a = start + (end - start) * t;
            map(rect, cx + r * a.cos(), cy + r * a.sin())
        })
        .collect();
    p.add(eframe::egui::Shape::line(pts, s));
}

pub fn draw(p: &Painter, center: Pos2, size: f32, icon: LucideIcon, color: Color32) {
    let rect = Rect::from_center_size(center, Vec2::splat(size));
    let stroke_w = (size * 0.088).max(1.35);
    let s = Stroke::new(stroke_w, color);

    match icon {
        LucideIcon::Check => {
            poly(p, rect, &[(4.5, 12.5), (9.5, 17.5), (19.5, 7.0)], s, false);
        }
        LucideIcon::Shield => {
            poly(
                p,
                rect,
                &[
                    (12.0, 2.5),
                    (19.5, 5.5),
                    (19.5, 11.5),
                    (16.8, 17.0),
                    (12.0, 21.5),
                    (7.2, 17.0),
                    (4.5, 11.5),
                    (4.5, 5.5),
                ],
                s,
                true,
            );
        }
        LucideIcon::ShieldCheck => {
            draw(p, center, size, LucideIcon::Shield, color);
            poly(p, rect, &[(8.8, 12.2), (11.1, 14.5), (15.5, 9.8)], s, false);
        }
        LucideIcon::ShieldAlert => {
            draw(p, center, size, LucideIcon::Shield, color);
            seg(p, rect, 12.0, 8.2, 12.0, 13.0, s);
            p.circle_filled(map(rect, 12.0, 16.0), stroke_w * 0.62, color);
        }
        LucideIcon::Lock => {
            let body = Rect::from_min_max(map(rect, 4.5, 11.0), map(rect, 19.5, 21.0));
            p.rect_stroke(body, Rounding::same(size * 0.12), s);
            arc(p, rect, 12.0, 8.0, 4.2, PI, 0.0, s);
            seg(p, rect, 7.8, 8.0, 7.8, 11.0, s);
            seg(p, rect, 16.2, 8.0, 16.2, 11.0, s);
        }
        LucideIcon::Unlock => {
            let body = Rect::from_min_max(map(rect, 4.5, 11.0), map(rect, 19.5, 21.0));
            p.rect_stroke(body, Rounding::same(size * 0.12), s);
            arc(p, rect, 12.0, 7.5, 4.2, PI, -0.35, s);
            seg(p, rect, 7.8, 7.5, 7.8, 11.0, s);
        }
        LucideIcon::Scan => {
            // 4 crisp corner brackets + center scan beam
            poly(p, rect, &[(3.5, 8.0), (3.5, 3.5), (8.0, 3.5)], s, false);
            poly(p, rect, &[(16.0, 3.5), (20.5, 3.5), (20.5, 8.0)], s, false);
            poly(p, rect, &[(20.5, 16.0), (20.5, 20.5), (16.0, 20.5)], s, false);
            poly(p, rect, &[(8.0, 20.5), (3.5, 20.5), (3.5, 16.0)], s, false);
            seg(p, rect, 6.5, 12.0, 17.5, 12.0, s);
        }
        LucideIcon::StopSquare => {
            let box_r = Rect::from_min_max(map(rect, 6.0, 6.0), map(rect, 18.0, 18.0));
            p.rect_stroke(box_r, Rounding::same(size * 0.12), s);
        }
        LucideIcon::RefreshCw => {
            arc(p, rect, 12.0, 12.0, 7.4, -0.65, PI * 1.45, s);
            poly(p, rect, &[(16.2, 4.2), (19.2, 7.4), (15.6, 8.4)], s, false);
        }
        LucideIcon::KeyRound => {
            p.circle_stroke(map(rect, 8.2, 14.8), size * 0.17, s);
            seg(p, rect, 11.1, 11.9, 19.5, 3.8, s);
            seg(p, rect, 16.2, 7.0, 18.8, 9.6, s);
            seg(p, rect, 18.2, 5.1, 20.4, 7.3, s);
        }
        LucideIcon::Layers => {
            poly(p, rect, &[(12.0, 3.5), (21.0, 8.2), (12.0, 13.0), (3.0, 8.2)], s, true);
            poly(p, rect, &[(3.0, 12.4), (12.0, 17.0), (21.0, 12.4)], s, false);
            poly(p, rect, &[(3.0, 16.4), (12.0, 21.0), (21.0, 16.4)], s, false);
        }
        LucideIcon::Battery => {
            let body = Rect::from_min_max(map(rect, 2.5, 7.2), map(rect, 19.2, 16.8));
            p.rect_stroke(body, Rounding::same(size * 0.10), s);
            seg(p, rect, 21.2, 10.2, 21.2, 13.8, s);
            let fill = Rect::from_min_max(map(rect, 5.2, 9.8), map(rect, 13.5, 14.2));
            p.rect_filled(fill, Rounding::same(size * 0.04), color);
        }
        LucideIcon::Cpu => {
            let body = Rect::from_min_max(map(rect, 6.2, 6.2), map(rect, 17.8, 17.8));
            p.rect_stroke(body, Rounding::same(size * 0.09), s);
            let core = Rect::from_min_max(map(rect, 9.8, 9.8), map(rect, 14.2, 14.2));
            p.rect_stroke(core, Rounding::same(size * 0.04), s);
            for d in [9.0, 15.0] {
                seg(p, rect, d, 3.0, d, 6.2, s);
                seg(p, rect, d, 17.8, d, 21.0, s);
                seg(p, rect, 3.0, d, 6.2, d, s);
                seg(p, rect, 17.8, d, 21.0, d, s);
            }
        }
        LucideIcon::Moon => {
            arc(p, rect, 13.0, 11.2, 7.2, 0.75, PI * 1.48, s);
            arc(p, rect, 15.6, 8.8, 5.6, 1.35, PI * 1.15, s);
        }
        LucideIcon::Monitor => {
            let scr = Rect::from_min_max(map(rect, 3.0, 4.0), map(rect, 21.0, 16.0));
            p.rect_stroke(scr, Rounding::same(size * 0.10), s);
            seg(p, rect, 12.0, 16.0, 12.0, 20.0, s);
            seg(p, rect, 8.0, 20.0, 16.0, 20.0, s);
        }
        LucideIcon::FolderLock => {
            poly(
                p,
                rect,
                &[(3.0, 6.0), (9.2, 6.0), (11.2, 8.5), (21.0, 8.5), (21.0, 12.0)],
                s,
                false,
            );
            poly(p, rect, &[(3.0, 6.0), (3.0, 19.2), (11.5, 19.2)], s, false);
            let lb = Rect::from_min_max(map(rect, 13.5, 15.2), map(rect, 21.0, 20.8));
            p.rect_stroke(lb, Rounding::same(size * 0.08), s);
            arc(p, rect, 17.25, 13.6, 2.2, PI, 0.0, s);
        }
        LucideIcon::FilePlus => {
            poly(p, rect, &[(6.0, 3.0), (14.0, 3.0), (19.0, 8.0), (19.0, 21.0), (6.0, 21.0)], s, true);
            poly(p, rect, &[(14.0, 3.0), (14.0, 8.0), (19.0, 8.0)], s, false);
            seg(p, rect, 12.5, 12.0, 12.5, 17.6, s);
            seg(p, rect, 9.7, 14.8, 15.3, 14.8, s);
        }
        LucideIcon::FileText => {
            poly(p, rect, &[(6.0, 3.0), (14.0, 3.0), (19.0, 8.0), (19.0, 21.0), (6.0, 21.0)], s, true);
            poly(p, rect, &[(14.0, 3.0), (14.0, 8.0), (19.0, 8.0)], s, false);
            seg(p, rect, 9.2, 12.6, 15.8, 12.6, s);
            seg(p, rect, 9.2, 16.4, 14.0, 16.4, s);
        }
        LucideIcon::Search => {
            p.circle_stroke(map(rect, 10.6, 10.6), size * 0.27, s);
            seg(p, rect, 15.3, 15.3, 20.5, 20.5, s);
        }
        LucideIcon::Download => {
            seg(p, rect, 12.0, 4.0, 12.0, 15.5, s);
            poly(p, rect, &[(7.5, 11.2), (12.0, 15.8), (16.5, 11.2)], s, false);
            poly(p, rect, &[(4.0, 16.8), (4.0, 20.2), (20.0, 20.2), (20.0, 16.8)], s, false);
        }
        LucideIcon::Trash2 => {
            seg(p, rect, 3.8, 6.5, 20.2, 6.5, s);
            poly(p, rect, &[(8.8, 6.5), (9.6, 3.8), (14.4, 3.8), (15.2, 6.5)], s, false);
            poly(p, rect, &[(6.2, 6.5), (7.2, 20.5), (16.8, 20.5), (17.8, 6.5)], s, false);
            seg(p, rect, 10.2, 10.5, 10.2, 16.5, s);
            seg(p, rect, 13.8, 10.5, 13.8, 16.5, s);
        }
        LucideIcon::Eye => {
            arc(p, rect, 12.0, 16.6, 11.5, PI * 1.19, PI * 1.81, s);
            arc(p, rect, 12.0, 7.4, 11.5, PI * 0.19, PI * 0.81, s);
            p.circle_stroke(map(rect, 12.0, 12.0), size * 0.115, s);
        }
        LucideIcon::EyeOff => {
            draw(p, center, size, LucideIcon::Eye, color);
            seg(p, rect, 4.0, 4.0, 20.0, 20.0, s);
        }
        LucideIcon::Power => {
            seg(p, rect, 12.0, 3.2, 12.0, 11.6, s);
            arc(p, rect, 12.0, 12.8, 7.2, -0.95, PI + 0.95, s);
        }
        LucideIcon::History => {
            arc(p, rect, 12.0, 12.0, 8.0, -FRAC_PI_2 - 0.8, PI * 1.38, s);
            poly(p, rect, &[(3.2, 4.8), (3.8, 9.2), (8.2, 8.6)], s, false);
            seg(p, rect, 12.0, 7.5, 12.0, 12.2, s);
            seg(p, rect, 12.0, 12.2, 15.6, 14.2, s);
        }
        LucideIcon::Sliders => {
            for y in [7.0, 12.0, 17.0] {
                seg(p, rect, 3.5, y, 20.5, y, s);
            }
            p.circle_filled(map(rect, 8.5, 7.0), size * 0.095, color);
            p.circle_filled(map(rect, 15.5, 12.0), size * 0.095, color);
            p.circle_filled(map(rect, 10.2, 17.0), size * 0.095, color);
        }
        LucideIcon::Copy => {
            let back = Rect::from_min_max(map(rect, 4.0, 4.0), map(rect, 14.5, 14.5));
            p.rect_stroke(back, Rounding::same(size * 0.10), s);
            let front = Rect::from_min_max(map(rect, 9.2, 9.2), map(rect, 20.0, 20.0));
            p.rect_filled(front, Rounding::same(size * 0.10), Color32::from_rgb(24, 25, 30));
            p.rect_stroke(front, Rounding::same(size * 0.10), s);
        }
        LucideIcon::AlertTriangle => {
            poly(p, rect, &[(12.0, 3.2), (21.2, 19.8), (2.8, 19.8)], s, true);
            seg(p, rect, 12.0, 9.2, 12.0, 14.0, s);
            p.circle_filled(map(rect, 12.0, 17.0), stroke_w * 0.62, color);
        }
        LucideIcon::Zap => {
            poly(
                p,
                rect,
                &[(13.2, 2.5), (4.8, 13.4), (11.5, 13.4), (10.5, 21.5), (19.2, 10.6), (12.5, 10.6)],
                s,
                true,
            );
        }
    }
}
