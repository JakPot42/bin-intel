/// Shannon entropy: H = -sum(p_i * log2(p_i)) over all distinct byte values.
/// Returns bits per byte in [0.0, 8.0].
/// 0.0 = all same byte. 8.0 = perfectly uniform 256-byte distribution.
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn classify(entropy: f64) -> &'static str {
    if entropy >= 7.2 {
        "HIGH (likely packed/encrypted)"
    } else if entropy >= 6.5 {
        "ELEVATED (possible packing)"
    } else if entropy >= 3.0 {
        "NORMAL"
    } else {
        "LOW (sparse/zero-filled)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_empty_is_zero() {
        assert_eq!(shannon(&[]), 0.0);
    }

    #[test]
    fn entropy_single_repeated_byte_is_zero() {
        let data = vec![0x41u8; 1024];
        assert_eq!(shannon(&data), 0.0);
    }

    #[test]
    fn entropy_two_equal_values_is_one() {
        // 50/50 split between two values → H = 1.0
        let data: Vec<u8> = (0..512).map(|i| (i % 2) as u8).collect();
        let h = shannon(&data);
        assert!((h - 1.0).abs() < 0.001, "expected 1.0, got {h}");
    }

    #[test]
    fn entropy_uniform_256_values_is_eight() {
        // One of each byte value → H = log2(256) = 8.0
        let data: Vec<u8> = (0u8..=255).collect();
        let h = shannon(&data);
        assert!((h - 8.0).abs() < 0.001, "expected 8.0, got {h}");
    }

    #[test]
    fn entropy_classify_thresholds() {
        assert_eq!(classify(7.5), "HIGH (likely packed/encrypted)");
        assert_eq!(classify(6.7), "ELEVATED (possible packing)");
        assert_eq!(classify(5.0), "NORMAL");
        assert_eq!(classify(1.0), "LOW (sparse/zero-filled)");
    }
}
