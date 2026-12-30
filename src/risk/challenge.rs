// Render challenges entirely on the server. The response contains only pixels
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
pub(super) fn new(method: &str) -> Result<(Value, Value)> {
    let mut rng = rand::thread_rng();
    if method == "text" {
        let digits: Vec<u8> = (0..7).map(|_| rng.gen_range(0..10)).collect();
        let positions: Vec<_> = (0..7)
            .collect::<Vec<usize>>()
            .choose_multiple(&mut rng, 4)
            .cloned()
            .collect();
        let ask = positions
            .iter()
            .map(|v| (v + 1).to_string())
            .collect::<Vec<_>>()
            .join("、");
        let expected = positions
            .iter()
            .map(|&p| digits[p].to_string())
            .collect::<String>();
        return Ok((
            json!({"method":"text","instruction":format!("数字依次为 {}。请按顺序填写第 {ask} 位数字。",digits.iter().map(u8::to_string).collect::<Vec<_>>().join("、"))}),
            json!(expected),
        ));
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
        "pick" | "text" => !input.is_null() && expected == input,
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
    fn challenge_response_keeps_answers_server_side() {
        for method in ["pick", "rotate", "slide", "text"] {
            for _ in 0..3 {
                let (data, expected) = new(method).unwrap();
                assert_eq!(data["method"], method);
                assert!(data.get("answer").is_none());
                assert!(matches(method, &expected, &expected));
                assert!(!matches(method, &expected, &Value::Null));
                assert!(!matches(method, &expected, &json!(-100)));
                if method != "text" {
                    assert!(field(&data, "image").starts_with("data:image/png;base64,"));
                }
            }
        }
    }
}
