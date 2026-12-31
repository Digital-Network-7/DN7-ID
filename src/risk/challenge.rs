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
// Four groups of short beeps, one count per digit. Fixed-length 8-bit mono
// PCM keeps the response under 80 KiB regardless of the answer. No text,
// cue points or per-beep timings are included in the container.
fn audio(rng: &mut impl Rng) -> (Value, Value) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    const RATE: u32 = 8000;
    const GROUP: usize = 14400;
    const SAMPLES: usize = 4 * GROUP;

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
    let phase = std::f32::consts::TAU * rng.gen_range(550.0..750.0) / RATE as f32;
    for group in wav[44..].as_chunks_mut::<GROUP>().0 {
        // A quiet noise floor and a low, slowly fading background tone.
        // Keep it well below the short, higher-pitched counting cues.
        let noise = rng.gen_range(3..=5i16);
        for sample in group.iter_mut() {
            *sample = (128 + rng.gen_range(-noise..=noise)) as u8;
        }
        let low = std::f32::consts::TAU * rng.gen_range(160.0..240.0) / RATE as f32;
        let level = rng.gen_range(7.0..13.0);
        let len = rng.gen_range(2800..=4600);
        let start = rng.gen_range(0..=GROUP - len);
        for (i, sample) in group[start..start + len].iter_mut().enumerate() {
            let fade = (std::f32::consts::PI * i as f32 / len as f32).sin();
            *sample = (f32::from(*sample) + level * fade * (low * i as f32).sin()).round() as u8;
        }
        let count = rng.gen_range(1..=6u8);
        answer.push(char::from(b'0' + count));
        let mut start = rng.gen_range(1000..=1400);
        for _ in 0..count {
            let len = rng.gen_range(760..=920);
            let volume = rng.gen_range(65.0..88.0);
            for (i, sample) in group[start..start + len].iter_mut().enumerate() {
                let fade = i.min(len - 1 - i).min(80) as f32 / 80.;
                *sample =
                    (f32::from(*sample) + volume * fade * (phase * i as f32).sin()).round() as u8;
            }
            start += rng.gen_range(1730..=1940);
        }
    }
    (
        json!({"method":"audio","instruction":"听四组提示音，依次输入每组的响声次数。每组有 1 到 6 声，可以重复播放。",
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
                for y in -22..=22 {
                    for x in -22..=22 {
                        if shape(*id, x, y) {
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
            for (x, y, p) in img.enumerate_pixels_mut() {
                let a = x as f64 - 90.;
                let b = y as f64 - 90.;
                let dx = (a * cos + b * sin).abs();
                let dy = b * cos - a * sin;
                if (68.0..=71.).contains(&a.hypot(b)) {
                    *p = Rgb(COLORS[1]);
                }
                if ((-55.0..=-8.).contains(&dy) && dx <= (dy + 56.) * 0.8)
                    || ((-9.0..=46.).contains(&dy) && dx < 12.)
                {
                    *p = Rgb(COLORS[0]);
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
                            img.put_pixel((cx + x) as u32, (cy + y) as u32, Rgb([46, 75, 128]))
                        }
                    }
                }
            }
            for (x, y, p) in img.enumerate_pixels_mut() {
                let dx = (x as i32 - center).abs();
                let dy = (y as i32 - 75).abs();
                if dx.max(dy) <= 20 {
                    *p = Rgb(if dx.max(dy) >= 18 {
                        COLORS[2]
                    } else {
                        [8, 18, 40]
                    });
                }
            }
            ("移动滑块，将方块与空位对齐".to_string(), json!(answer))
        }
        _ => return Err(bad("验证方式无效")),
    };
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
    fn audio_has_a_low_background_and_headroom_for_the_cues() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rand::{SeedableRng, rngs::StdRng};

        let mut rng = StdRng::seed_from_u64(173);
        let mut peaks = Vec::new();
        for _ in 0..3 {
            let (data, _) = audio(&mut rng);
            let src = field(&data, "audio")
                .strip_prefix("data:audio/wav;base64,")
                .unwrap();
            let wav = STANDARD.decode(src).unwrap();
            for group in wav[44..].as_chunks::<14400>().0 {
                for gap in [&group[..900], &group[12400..]] {
                    assert!(gap.windows(2).filter(|p| p[0] != p[1]).count() > gap.len() / 2);
                    assert!(gap.iter().all(|x| x.abs_diff(128) <= 20));
                }
                let peak = group.iter().map(|x| x.abs_diff(128)).max().unwrap();
                assert!((56..=110).contains(&peak));
                peaks.push(peak);
            }
        }
        assert!(peaks.iter().max().unwrap() - peaks.iter().min().unwrap() > 5);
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
                    assert_eq!(wave.len(), 57644);
                    assert_eq!(&wave[..4], b"RIFF");
                    assert_eq!(&wave[36..40], b"data");
                    assert_eq!(data.as_object().unwrap().len(), 3);
                    let code = expected.as_str().unwrap();
                    assert_eq!(code.len(), 4);
                    assert!(code.bytes().all(|b| (b'1'..=b'6').contains(&b)));
                    assert!(!field(&data, "instruction").contains(code));
                    assert!(
                        wave[44..]
                            .as_chunks::<14400>()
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
