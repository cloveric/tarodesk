//! Studio-grade Dark & Light design system + automatic system CJK font loader.

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, Margin, Stroke, Visuals,
};
use std::sync::Arc;
use tarodesk_core::ThemeMode;

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub rail_bg: Color32,
    pub card_bg: Color32,
    pub card_elevated: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub success: Color32,
    pub success_soft: Color32,
    pub warning: Color32,
    pub warning_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(13, 17, 23),
            rail_bg: Color32::from_rgb(17, 22, 30),
            card_bg: Color32::from_rgb(22, 27, 37),
            card_elevated: Color32::from_rgb(30, 38, 52),
            border: Color32::from_rgb(42, 52, 68),
            text_primary: Color32::from_rgb(241, 245, 249),
            text_secondary: Color32::from_rgb(156, 169, 188),
            text_muted: Color32::from_rgb(107, 120, 140),
            accent: Color32::from_rgb(56, 152, 255),
            accent_soft: Color32::from_rgba_premultiplied(24, 52, 92, 200),
            success: Color32::from_rgb(34, 197, 94),
            success_soft: Color32::from_rgba_premultiplied(16, 62, 38, 200),
            warning: Color32::from_rgb(245, 158, 11),
            warning_soft: Color32::from_rgba_premultiplied(72, 48, 12, 200),
            danger: Color32::from_rgb(239, 68, 68),
            danger_soft: Color32::from_rgba_premultiplied(74, 24, 28, 200),
        }
    }

    pub fn light() -> Self {
        Self {
            bg: Color32::from_rgb(244, 246, 250),
            rail_bg: Color32::from_rgb(255, 255, 255),
            card_bg: Color32::from_rgb(255, 255, 255),
            card_elevated: Color32::from_rgb(241, 245, 249),
            border: Color32::from_rgb(222, 228, 238),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(71, 85, 105),
            text_muted: Color32::from_rgb(122, 134, 154),
            accent: Color32::from_rgb(37, 99, 235),
            accent_soft: Color32::from_rgb(224, 236, 255),
            success: Color32::from_rgb(22, 163, 74),
            success_soft: Color32::from_rgb(220, 252, 231),
            warning: Color32::from_rgb(217, 119, 6),
            warning_soft: Color32::from_rgb(254, 243, 199),
            danger: Color32::from_rgb(220, 38, 38),
            danger_soft: Color32::from_rgb(254, 226, 226),
        }
    }
}

pub fn apply_theme(ctx: &Context, mode: ThemeMode) -> Palette {
    let is_dark = match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => ctx
            .system_theme()
            .map(|t| t == egui::Theme::Dark)
            .unwrap_or(true),
    };
    let pal = if is_dark {
        Palette::dark()
    } else {
        Palette::light()
    };

    let mut visuals = if is_dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    visuals.panel_fill = pal.bg;
    visuals.window_fill = pal.card_bg;
    visuals.faint_bg_color = pal.card_elevated;
    visuals.extreme_bg_color = if is_dark {
        Color32::from_rgb(10, 13, 19)
    } else {
        Color32::from_rgb(236, 240, 246)
    };
    visuals.override_text_color = Some(pal.text_primary);
    visuals.selection.bg_fill = pal.accent;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = pal.card_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = pal.card_elevated;
    visuals.widgets.inactive.weak_bg_fill = pal.card_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = if is_dark {
        Color32::from_rgb(40, 50, 68)
    } else {
        Color32::from_rgb(228, 235, 245)
    };
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = pal.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    ctx.set_visuals(visuals);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16);
    ctx.set_style(style);

    pal
}

/// Load a system CJK sans-serif font so Chinese & English render crisply with zero tofu boxes.
pub fn install_system_fonts(ctx: &Context) {
    let candidates: &[&str] = &[
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    ];

    let mut fonts = FontDefinitions::default();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "system_cjk".to_owned(),
                Arc::new(FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("system_cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("system_cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn card_frame(pal: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(pal.card_bg)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(20))
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(11.5).strong().color(fg));
        });
}
