// Render challenges entirely on the server. The response contains only media
// and instructions. Randomized answers stay in the expiring encrypted ticket.
use super::*;
use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use rand::{Rng, seq::SliceRandom};

fn png(img: RgbImage) -> Result<String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut buf = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(img)
        .write_to(&mut buf, ImageFormat::Png)
        .map_err(|_| busy())?;
    Ok(format!(
        "data:image/png;base64,{}",
        STANDARD.encode(buf.into_inner())
    ))
}
fn shape(id: usize, x: i32, y: i32) -> bool {
    let a = x.abs();
    let b = y.abs();
    match id {
        0 => x * x + y * y <= 17 * 17,
        1 => a + b <= 22,
        2 => a.max(b) <= 16,
        3 => (-20..=16).contains(&y) && a * 2 <= y + 20,
        4 => a.min(b) <= 5 && a.max(b) <= 19,
        _ => (11 * 11..=19 * 19).contains(&(x * x + y * y)),
    }
}
const NAMES: [&str; 6] = ["实心圆", "菱形", "正方形", "三角形", "十字", "圆环"];
const COLORS: [[u8; 3]; 5] = [
    [92, 211, 255],
    [180, 156, 255],
    [129, 235, 197],
    [254, 192, 111],
    [215, 235, 255],
];
// Four groups with a fixed number of cues. Both directions share identical
// parameter distributions. Only pitch direction matters to the listener.
const RATE: u32 = 8000;
const GROUP: usize = 19200;
const SAMPLES: usize = 4 * GROUP;

// Vary the number of samples per cue and distribute spare time among the
// gaps. Cue groups remain separated for listeners who need to replay them.
fn timing(rng: &mut impl Rng) -> [(usize, usize); 7] {
    let mut samples = [(0, 0); 7];
    let mut position = rng.gen_range(910..=1250);
    for (i, slot) in samples.iter_mut().enumerate() {
        let remaining = 6 - i;
        let length = rng
            .gen_range(1290..=1840)
            .min(17100 - position - remaining * 1620);
        *slot = (position, length);
        position += length;
        if remaining > 0 {
            let space = 17100 - position - remaining * 1290 - (remaining - 1) * 330;
            position += rng.gen_range(330..=850).min(space);
        }
    }
    samples
}

fn sweep(buf: &mut [u8], rising: bool, rng: &mut impl Rng) {
    use std::f32::consts::TAU;
    let low = rng.gen_range(425.0..550.0);
    let span = rng.gen_range(460.0..625.0);
    let bend = rng.gen_range(-0.65..0.65);
    let wobble = rng.gen_range(35.0..85.0);
    let vibrato = rng.gen_range(1.5..3.5);
    let harmony = rng.gen_range(0.12..0.25);
    let mut overlay = rng.gen_range(0.0..TAU);
    let texture = rng.gen_range(350.0..1180.0);
    let amplitude = rng.gen_range(63.0..85.0);
    let mut phase = rng.gen_range(0.0..TAU);
    let last = buf.len() - 1;
    for (i, x) in buf.iter_mut().enumerate() {
        let t = i as f32 / last as f32;
        let progress = if rising { t } else { 1.0 - t };
        let freq = low + span * (progress + bend * progress * (1.0 - progress));
        let freq = freq + wobble * (t * vibrato * TAU).sin() * (t * std::f32::consts::PI).sin();
        phase += TAU * freq / RATE as f32;
        overlay += TAU * texture / RATE as f32;
        let envelope = i.min(last - i).min(112) as f32 / 112.;
        let sample = f32::from(*x)
            + (phase.sin() + harmony * (phase * 2.0).sin() + 0.12 * overlay.sin())
                * amplitude
                * envelope;
        *x = sample.round().clamp(20., 236.) as u8;
    }
}

fn audio(rng: &mut impl Rng) -> (Value, Value) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut wav = Vec::with_capacity(44 + SAMPLES);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + SAMPLES as u32).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&RATE.to_le_bytes());
    wav.extend_from_slice(&RATE.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(SAMPLES as u32).to_le_bytes());
    wav.resize(44 + SAMPLES, 128);

    let mut answer = String::with_capacity(4);
    for group in wav[44..].as_chunks_mut::<GROUP>().0 {
        let noise = rng.gen_range(3..=5i16);
        for sample in group.iter_mut() {
            *sample = (128 + rng.gen_range(-noise..=noise)) as u8;
        }
        let count = rng.gen_range(1..=6u8);
        answer.push(char::from(b'0' + count));
        let mut directions = [false; 7];
        directions[..usize::from(count)].fill(true);
        directions.shuffle(rng);
        // Leave quiet gaps between groups, even at the longest cue length.
        for ((start, len), rising) in timing(rng).into_iter().zip(directions) {
            sweep(&mut group[start..start + len], rising, rng);
        }
    }
    (
        json!({"method":"audio","instruction":"听四组提示音，每组只数音调上升的次数（1 到 6 次），忽略下降音。按顺序输入四个数字，可重复播放。",
            "audio":format!("data:audio/wav;base64,{}",STANDARD.encode(wav))}),
        json!(answer),
    )
}

pub(super) fn new(method: &str) -> Result<(Value, Value)> {
    let mut rng = rand::thread_rng();
    if method == "audio" {
        return Ok(audio(&mut rng));
    }
    let seed = rng.gen_range(0..140);
    let (w, h) = if method == "rotate" {
        (180, 180)
    } else {
        (300, 150)
    };
    let accent = *COLORS.choose(&mut rng).unwrap();
    let mut img = RgbImage::from_fn(w, h, |x, y| {
        let c = (((x + y + seed) % 53) / 8 + ((x * y + seed) % 13)) as u8;
        Rgb([20 + c, 39 + c, 79 + c + (x / 9) as u8])
    });
    let (instruction, answer) = match method {
        "pick" => {
            let mut ids = [0, 1, 2, 3, 4, 5];
            ids.shuffle(&mut rng);
            let targets: Vec<_> = (0..6)
                .collect::<Vec<usize>>()
                .choose_multiple(&mut rng, 3)
                .cloned()
                .collect();
            for (i, id) in ids.iter().enumerate() {
                let cx = 50 + 100 * (i as i32 % 3) + rng.gen_range(-7..=7);
                let cy = 37 + 75 * (i as i32 / 3) + rng.gen_range(-6..=6);
                let color = Rgb(*COLORS.choose(&mut rng).unwrap());
                let scale = rng.gen_range(0.88f32..1.10);
                let (sin, cos) = rng.gen_range(-0.15f32..0.15).sin_cos();
                for y in -22..=22 {
                    for x in -22..=22 {
                        let sx = (x as f32 * cos - y as f32 * sin) / scale;
                        let sy = (x as f32 * sin + y as f32 * cos) / scale;
                        if shape(*id, sx.round() as i32, sy.round() as i32) {
                            img.put_pixel((cx + x) as u32, (cy + y) as u32, color)
                        }
                    }
                }
            }
            let ask = targets
                .iter()
                .map(|&i| NAMES[ids[i]])
                .collect::<Vec<_>>()
                .join("、");
            (format!("依次点选{ask}"), json!(targets))
        }
        "rotate" => {
            let angle: i32 = rng.gen_range(3..=33) * 10;
            let (sin, cos) = (angle as f64).to_radians().sin_cos();
            let shaft = rng.gen_range(9.0..14.0);
            let radius = rng.gen_range(67.0..77.0);
            for (x, y, p) in img.enumerate_pixels_mut() {
                let a = x as f64 - 90.;
                let b = y as f64 - 90.;
                let dx = (a * cos + b * sin).abs();
                let dy = b * cos - a * sin;
                if (a.hypot(b) - radius).abs() < 1.8 {
                    *p = Rgb(accent);
                }
                if ((-55.0..=-8.).contains(&dy) && dx <= (dy + 56.) * 0.8)
                    || ((-9.0..=46.).contains(&dy) && dx < shaft)
                {
                    *p = Rgb(accent);
                }
            }
            ("旋转图案，让箭头朝正上方".to_string(), json!(360 - angle))
        }
        "slide" => {
            let answer: i32 = rng.gen_range(20..=96);
            let center = 21 + 258 * answer / 100;
            for i in 0..16 {
                let cx = rng.gen_range(18..280);
                let cy = if i % 2 == 0 { 25 } else { 125 };
                for y in -15..=15 {
                    for x in -15..=15 {
                        if shape(i % 6, x, y) {
                            img.put_pixel(
                                (cx + x) as u32,
                                (cy + y) as u32,
                                Rgb(accent.map(|x| x / 2)),
                            )
                        }
                    }
                }
            }
            for (x, y, p) in img.enumerate_pixels_mut() {
                let dx = (x as i32 - center).abs();
                let dy = (y as i32 - 75).abs();
                if dx.max(dy) <= 20 {
                    *p = Rgb(if dx.max(dy) >= 18 {
                        accent
                    } else {
                        [8, 18, 40]
                    });
                }
            }
            ("移动滑块，将方块与空位对齐".to_string(), json!(answer))
        }
        _ => return Err(bad("验证方式无效")),
    };
    // Blend a common translucent colour field across the illustration.
    // The cues keep their contrast, but no element uses a marker colour.
    let tint = *COLORS.choose(&mut rng).unwrap();

    for (x, y, p) in img.enumerate_pixels_mut() {
        let mix = 12 + ((x + 2 * y + seed) % 41).abs_diff(20);
        let noise = rng.gen_range(-10i32..=10);
        for (c, t) in p.0.iter_mut().zip(tint) {
            let base = (u32::from(*c) * (160 - mix) + u32::from(t) * mix) / 160;
            *c = (base as i32 + noise).clamp(0, 255) as u8;
        }
    }
    Ok((
        json!({"method":method,"instruction":instruction,"image":png(img)?}),
        answer,
    ))
}
pub(super) fn matches(method: &str, expected: &Value, input: &Value) -> bool {
    match method {
        "pick" | "audio" => !input.is_null() && expected == input,
        "slide" | "rotate" => expected
            .as_i64()
            .zip(input.as_i64())
            .is_some_and(|(expect, n)| n.abs_diff(expect) <= if method == "slide" { 2 } else { 6 }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audio_groups_use_variable_spacing_and_preserve_quiet_margins() {
        use rand::{SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(22);
        for _ in 0..40 {
            let cues = timing(&mut rng);
            assert!(cues[0].0 >= 900);
            assert!(cues[6].0 + cues[6].1 <= 17100);
            assert!(cues.windows(2).all(|x| x[1].0 >= x[0].0 + x[0].1 + 280));
            assert!(
                cues.windows(2)
                    .any(|x| x[1].0 - x[0].0 != cues[1].0 - cues[0].0)
            );
        }
    }
    #[test]
    fn directions_have_comparable_loudness_and_soft_edges() {
        use rand::{SeedableRng, rngs::StdRng};
        for seed in 1..16 {
            let render = |rising| {
                let mut data = [128; 1500];
                sweep(&mut data, rising, &mut StdRng::seed_from_u64(seed));
                assert_eq!((data[0], data[1499]), (128, 128));
                let power: f64 = data.iter().map(|x| (f64::from(*x) - 128.).powi(2)).sum();
                (power / data.len() as f64).sqrt()
            };
            let (up, down) = (render(true), render(false));
            assert!(up > 35. && down > 35. && (up - down).abs() < 2.);
        }
    }

    #[test]
    fn audio_format_replay_instructions_and_headroom_are_stable() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rand::{SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(173);
        for _ in 0..4 {
            let (data, _) = audio(&mut rng);
            let text = field(&data, "instruction");
            assert!(text.contains("上升") && text.contains("下降") && text.contains("重复播放"));
            let wav = STANDARD
                .decode(
                    field(&data, "audio")
                        .strip_prefix("data:audio/wav;base64,")
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(&wav[24..28], &8000u32.to_le_bytes());
            assert_eq!(&wav[40..44], &76800u32.to_le_bytes());
            assert_eq!(wav.len(), 76844);
            for group in wav[44..].as_chunks::<19200>().0 {
                for gap in [&group[..900], &group[17100..]] {
                    assert!(gap.iter().all(|x| x.abs_diff(128) <= 20));
                    assert!(gap.windows(2).any(|pair| pair[0] != pair[1]));
                }
                assert!(group.iter().all(|x| x.abs_diff(128) < 110));
            }
        }
    }
    #[test]
    fn challenge_response_keeps_answers_server_side() {
        for method in ["pick", "rotate", "slide", "audio"] {
            for _ in 0..3 {
                let (data, expected) = new(method).unwrap();
                assert_eq!(data["method"], method);
                assert!(data.get("answer").is_none());
                assert!(matches(method, &expected, &expected));
                assert!(!matches(method, &expected, &Value::Null));
                assert!(!matches(method, &expected, &json!(-100)));
                if method == "audio" {
                    use base64::{Engine, engine::general_purpose::STANDARD};
                    let src = field(&data, "audio")
                        .strip_prefix("data:audio/wav;base64,")
                        .unwrap();
                    let wave = STANDARD.decode(src).unwrap();
                    assert_eq!(wave.len(), 76844);
                    assert_eq!(&wave[..4], b"RIFF");
                    assert_eq!(&wave[36..40], b"data");
                    assert_eq!(data.as_object().unwrap().len(), 3);
                    let code = expected.as_str().unwrap();
                    assert_eq!(code.len(), 4);
                    assert!(code.bytes().all(|b| (b'1'..=b'6').contains(&b)));
                    assert!(!field(&data, "instruction").contains(code));
                    assert!(
                        wave[44..]
                            .as_chunks::<19200>()
                            .0
                            .iter()
                            .all(|chunk| chunk.iter().any(|x| *x != 128))
                    );
                } else {
                    assert!(field(&data, "image").starts_with("data:image/png;base64,"));
                }
            }
        }
    }
}
