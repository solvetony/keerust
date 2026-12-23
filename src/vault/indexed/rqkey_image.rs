use super::hybrid::{MAX_PART, check_key};
use crate::vault::Locked;
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Cursor, Read, Seek, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const IMAGE_LIMIT: u64 = 64 * 1024 * 1024;
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG: &[u8] = b"\xff\xd8";
const HEADER: usize = 4 + 16;

pub struct Preview {
    pub extension: &'static str,
    pub width: usize,
    pub height: usize,
    pub capacity: usize,
    pub thumbnail: Vec<u8>,
}

enum Cover {
    Png {
        width: usize,
        height: usize,
        pixels: Vec<u8>,
        color: png::ColorType,
    },
    Jpeg {
        coefficients: jpeg::JpegCoefficients,
        orientation: Option<u8>,
    },
}

fn open_regular(path: &Path) -> Result<File> {
    #[cfg(target_os = "linux")]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(not(target_os = "linux"))]
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "Choose a regular file");
    Ok(file)
}

fn dimensions(width: usize, height: usize) -> Result<()> {
    ensure!(
        width > 0
            && height > 0
            && width <= 16384
            && height <= 16384
            && width * height <= 24_000_000,
        "Choose an image up to 24 megapixels and 16384 pixels per side"
    );
    Ok(())
}

fn encode_png(
    out: impl Write,
    width: usize,
    height: usize,
    color: png::ColorType,
    pixels: &[u8],
) -> Result<()> {
    let mut encoder = png::Encoder::new(out, width as u32, height as u32);
    encoder.set_color(color);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(pixels)?;
    writer.finish()?;
    Ok(())
}

fn thumbnail(width: usize, height: usize, color: png::ColorType, pixels: &[u8]) -> Result<Vec<u8>> {
    let step = width.max(height).div_ceil(160);
    let channels = color.samples();
    let mut small = Vec::new();
    for row in pixels.chunks_exact(channels * width).step_by(step) {
        for pixel in row.chunks_exact(channels).step_by(step) {
            small.extend_from_slice(pixel);
        }
    }
    let mut data = Vec::new();
    encode_png(
        &mut data,
        width.div_ceil(step),
        height.div_ceil(step),
        color,
        &small,
    )?;
    Ok(data)
}

enum Slot<'a> {
    Sample(&'a mut u8),
    Ac(&'a mut i16),
}

impl Slot<'_> {
    fn bit(&self) -> u8 {
        match self {
            Self::Sample(value) => **value & 1,
            Self::Ac(value) => **value as u8 & 1,
        }
    }

    fn set(self, bit: u8) {
        let flip = self.bit() ^ bit;
        match self {
            Self::Sample(value) => *value ^= flip,
            Self::Ac(value) => *value = (value.abs() ^ i16::from(flip)) * value.signum(),
        }
    }
}

impl Cover {
    fn decode(file: &mut File, preview: bool) -> Result<(Self, Preview)> {
        let size = file.metadata()?.len();
        ensure!(
            (8..=IMAGE_LIMIT).contains(&size),
            "Choose a PNG or JPEG image up to 64 MiB"
        );
        file.rewind()?;
        let mut data = Zeroizing::new(vec![0; size as usize]);
        file.read_exact(&mut data)?;
        ensure!(file.read(&mut [0])? == 0, "Image changed while reading");
        let mut thumb = Vec::new();
        let (mut cover, width, height) = if data.starts_with(PNG) {
            let mut decoder = png::Decoder::new(Cursor::new(&data[..]));
            decoder.set_ignore_text_chunk(true);
            decoder.set_ignore_iccp_chunk(true);
            decoder.set_transformations(png::Transformations::EXPAND);
            let mut reader = decoder.read_info()?;
            let info = reader.info();
            let (width, height) = (info.width as usize, info.height as usize);
            dimensions(width, height)?;
            ensure!(
                info.animation_control.is_none() && info.bit_depth != png::BitDepth::Sixteen,
                "Choose a still PNG with at most 8 bits per channel"
            );
            let mut pixels = vec![0; reader.output_buffer_size().context("PNG is too large")?];
            let frame = reader.next_frame(&mut pixels)?;
            reader.finish()?;
            let color = frame.color_type;
            if preview {
                thumb = thumbnail(width, height, color, &pixels)?;
            }
            (
                Self::Png {
                    width,
                    height,
                    pixels,
                    color,
                },
                width,
                height,
            )
        } else if data.starts_with(JPEG) {
            let info = jpeg::probe(&data)?;
            dimensions(info.width, info.height)?;
            ensure!(
                matches!(info.components, 1 | 3)
                    && info.precision == 8
                    && !info.lossless
                    && !info.arithmetic,
                "Choose a standard 8-bit grayscale or color JPEG"
            );
            ensure!(
                data.ends_with(b"\xff\xd9"),
                "Incomplete JPEG or unsupported trailing data"
            );
            if preview {
                let rgb = jpeg::decompress_to(&data, jpeg::PixelFormat::Rgb)?.apply_orientation();
                thumb = thumbnail(rgb.width, rgb.height, png::ColorType::Rgb, &rgb.data)?;
            }
            let coefficients = jpeg::read_coefficients(&data)?;
            (
                Self::Jpeg {
                    coefficients,
                    orientation: info.exif_orientation,
                },
                info.width,
                info.height,
            )
        } else {
            bail!("Choose a PNG, JPG, or JPEG image");
        };
        let capacity = (cover.slots().count() / 8).saturating_sub(HEADER);
        let extension = match cover {
            Self::Png { .. } => "png",
            Self::Jpeg { .. } => "jpg",
        };
        Ok((
            cover,
            Preview {
                extension,
                width,
                height,
                capacity,
                thumbnail: thumb,
            },
        ))
    }

    fn slots(&mut self) -> Box<dyn Iterator<Item = Slot<'_>> + '_> {
        match self {
            Self::Png { pixels, color, .. } => {
                let channels = color.samples();
                let samples = if channels <= 2 { 1 } else { 3 };
                // Never modify alpha or use invisible pixels that editors may normalize.
                Box::new(
                    pixels
                        .chunks_exact_mut(channels)
                        .filter(move |p| channels == samples || p[samples] != 0)
                        .flat_map(move |p| p[..samples].iter_mut())
                        .map(Slot::Sample),
                )
            }
            Self::Jpeg { coefficients, .. } => {
                // Magnitude pairs (2,3), (4,5), ... stay eligible after changing parity.
                Box::new(
                    coefficients
                        .components
                        .iter_mut()
                        .flat_map(|c| &mut c.blocks)
                        .flat_map(|block| &mut block[1..])
                        .filter(|v| (2..=1023).contains(&v.unsigned_abs()))
                        .map(Slot::Ac),
                )
            }
        }
    }

    fn write(&self, file: &mut File) -> Result<()> {
        match self {
            Self::Png {
                width,
                height,
                pixels,
                color,
            } => encode_png(file, *width, *height, *color, pixels),
            Self::Jpeg {
                coefficients,
                orientation,
            } => {
                let encoded = Zeroizing::new(jpeg::write_coefficients_optimized(coefficients)?);
                if let Some(value @ 2..=8) = orientation {
                    // Preserve display rotation without copying GPS or the old EXIF thumbnail.
                    let first = if encoded[2..].starts_with(b"\xff\xe0") {
                        4 + u16::from_be_bytes([encoded[4], encoded[5]]) as usize
                    } else {
                        2
                    };
                    file.write_all(&encoded[..first])?;
                    file.write_all(
                        b"\xff\xe1\x00\x22Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0",
                    )?;
                    file.write_all(&[*value, 0, 0, 0, 0, 0, 0, 0])?;
                    file.write_all(&encoded[first..])?;
                } else {
                    file.write_all(&encoded)?;
                }
                Ok(())
            }
        }
    }

    fn extract(&mut self, capacity: usize) -> Result<(Locked<MAX_PART>, usize)> {
        let mut slots = self.slots();
        let mut header = [0; HEADER];
        read_bits(&mut slots, &mut header)?;
        let len = u32::from_be_bytes(header[..4].try_into()?) as usize;
        ensure!(
            (1..=capacity.min(MAX_PART)).contains(&len),
            "No intact RQKey found in this image"
        );
        let mut raw = Locked::<MAX_PART>::new()?;
        read_bits(&mut slots.step_by(capacity / len), &mut raw[..len])?;
        ensure!(
            header[4..] == Sha256::digest(&raw[..len])[..16],
            "No intact RQKey found. Editing or recompression can damage a hidden key."
        );
        Ok((raw, len))
    }
}

fn read_bits<'a>(slots: &mut impl Iterator<Item = Slot<'a>>, bytes: &mut [u8]) -> Result<()> {
    for byte in bytes {
        for _ in 0..8 {
            *byte = (*byte << 1)
                | slots
                    .next()
                    .context("Image is too small for an RQKey")?
                    .bit();
        }
    }
    Ok(())
}

fn write_bits<'a>(slots: &mut impl Iterator<Item = Slot<'a>>, bytes: &[u8]) -> Result<()> {
    for byte in bytes {
        for index in (0..8).rev() {
            slots
                .next()
                .context("Insufficient image capacity")?
                .set((byte >> index) & 1);
        }
    }
    Ok(())
}

fn raw_key(mut file: File) -> Result<(Locked<MAX_PART>, usize)> {
    let size = file.metadata()?.len();
    ensure!(
        (1..=MAX_PART as u64).contains(&size),
        "Invalid .rqkey file size"
    );
    let mut raw = Locked::<MAX_PART>::new()?;
    file.read_exact(&mut raw[..size as usize])?;
    ensure!(
        file.read(&mut [0])? == 0,
        "External key changed while reading"
    );
    Ok((raw, size as usize))
}

pub(super) fn read_key(path: &Path) -> Result<(Locked<MAX_PART>, usize)> {
    let mut file = open_regular(path)?;
    let mut signature = Zeroizing::new([0u8; 8]);
    file.read_exact(&mut *signature)?;
    file.rewind()?;
    if signature.starts_with(PNG) || signature.starts_with(JPEG) {
        let (mut image, info) = Cover::decode(&mut file, false)?;
        image.extract(info.capacity)
    } else {
        raw_key(file)
    }
}

fn validated_key(path: &Path) -> Result<(Locked<MAX_PART>, usize)> {
    ensure!(
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("rqkey")),
        "Choose a .rqkey file"
    );
    let (raw, len) = raw_key(open_regular(path)?)?;
    check_key(&raw[..len]).context("Not a valid KeeRust RQKey")?;
    Ok((raw, len))
}

pub fn key_size(path: &Path) -> Result<usize> {
    Ok(validated_key(path)?.1)
}

pub fn preview(path: &Path) -> Result<Preview> {
    let (_, mut info) = Cover::decode(&mut open_regular(path)?, true)?;
    info.capacity = info.capacity.min(MAX_PART);
    Ok(info)
}

pub fn verify(path: &Path) -> Result<()> {
    let (mut image, info) = Cover::decode(&mut open_regular(path)?, false)?;
    let (raw, len) = image.extract(info.capacity)?;
    check_key(&raw[..len]).context("The embedded data is not a valid KeeRust RQKey")
}

pub fn embed(image: &Path, key: &Path, folder: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        !name.contains(['/', '\\'])
            && !name.chars().any(char::is_control)
            && Path::new(name).file_name() == Some(name.as_ref()),
        "Enter a filename, not a path"
    );
    let dest = folder.join(name);
    ensure!(
        !dest.try_exists()?,
        "That name is already in use. Choose another filename."
    );
    let (raw, len) = validated_key(key)?;
    let (mut cover, info) = Cover::decode(&mut open_regular(image)?, false)?;
    let ext = dest
        .extension()
        .context("Include the image extension in the filename")?;
    ensure!(
        match &cover {
            Cover::Png { .. } => ext.eq_ignore_ascii_case("png"),
            Cover::Jpeg { .. } =>
                ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg"),
        },
        "Keep the original image format in the output filename"
    );
    ensure!(
        info.capacity >= len,
        "Not enough capacity. Choose a larger or more detailed image."
    );
    ensure!(
        cover.extract(info.capacity).is_err(),
        "This image already contains a hidden RQKey"
    );
    let key = &raw[..len];
    {
        let mut slots = cover.slots();
        write_bits(&mut slots, &(len as u32).to_be_bytes())?;
        write_bits(&mut slots, &Sha256::digest(key)[..16])?;
        write_bits(&mut slots.step_by(info.capacity / len), key)?;
    }
    let mut output =
        tempfile::NamedTempFile::new_in(folder).context("Choose a writable output folder")?;
    cover.write(output.as_file_mut())?;
    drop(cover);
    output.as_file().sync_all()?;
    let (mut saved, info) =
        Cover::decode(output.as_file_mut(), false).context("Cannot decode the saved image")?;
    let (recovered, size) = saved
        .extract(info.capacity)
        .context("Cannot verify the saved image")?;
    ensure!(
        key == &recovered[..size],
        "The recovered key differs from the original"
    );
    output
        .persist_noclobber(&dest)
        .context("Cannot publish the verified image without replacing an existing file")?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const KEY: &[u8] = include_bytes!("../../../tests/data/Login.rqkey");
    const COVER: &[u8] = include_bytes!("../../../assets/icons/keerust.png");

    #[test]
    fn image_roundtrip_and_corruption() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = dir.path().join("source.rqkey");
        let source = dir.path().join("source.png");
        fs::write(&key, KEY)?;
        fs::write(&source, COVER)?;
        let info = preview(&source)?;
        assert_eq!((info.width, info.height), (512, 512));
        assert!(!info.thumbnail.is_empty() && info.capacity >= KEY.len());
        assert_eq!(key_size(&key)?, KEY.len());
        assert!(verify(&source).is_err());
        let output = embed(&source, &key, dir.path(), "custom.PNG")?;
        verify(&output)?;
        assert!(embed(&source, &key, dir.path(), "custom.PNG").is_err());
        assert!(embed(&output, &key, dir.path(), "nested.png").is_err());
        let (raw, len) = read_key(&output)?;
        assert_eq!(&raw[..len], KEY);
        let (mut hidden, _) = Cover::decode(&mut File::open(&output)?, false)?;
        let (original, _) = Cover::decode(&mut File::open(&source)?, false)?;
        let (
            Cover::Png { pixels: saved, .. },
            Cover::Png {
                pixels: original, ..
            },
        ) = (&hidden, original)
        else {
            bail!("Expected PNG fixtures");
        };
        for (src, dst) in original
            .as_chunks::<4>()
            .0
            .iter()
            .zip(saved.as_chunks::<4>().0)
        {
            assert_eq!(src[3], dst[3]);
            for (&a, &b) in src[..3].iter().zip(&dst[..3]) {
                assert!(a.abs_diff(b) <= 1);
            }
        }
        let slot = hidden
            .slots()
            .nth(HEADER * 8)
            .context("missing payload bit")?;
        let flipped = slot.bit() ^ 1;
        slot.set(flipped);
        hidden.write(&mut File::create(&output)?)?;
        assert!(verify(&output).is_err());
        assert_eq!(fs::read(&source)?, COVER);
        assert_eq!(fs::read(&key)?, KEY);
        Ok(())
    }

    #[test]
    fn rejects_undersized_invalid_or_unsafe_input() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("small.png");
        let key = dir.path().join("source.rqkey");
        fs::write(&key, KEY)?;
        fs::write(
            &image,
            include_bytes!("../../../assets/icons/keerust-small.png"),
        )?;
        assert!(
            embed(&image, &key, dir.path(), "copy.png")
                .unwrap_err()
                .to_string()
                .contains("capacity")
        );
        assert!(embed(&image, &key, dir.path(), "../copy.png").is_err());
        fs::write(&image, &COVER[..32])?;
        assert!(preview(&image).is_err());
        fs::write(&key, b"not a key")?;
        assert!(key_size(&key).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn progressive_jpeg_roundtrip_preserves_dc_and_quantization() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = dir.path().join("source.rqkey");
        fs::write(&key, KEY)?;
        let source = dir.path().join("photo.jpeg");
        let samples: Vec<u8> = (0..641 * 643 * 3)
            .scan(1_u32, |state, _| {
                *state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                Some((*state >> 24) as u8)
            })
            .collect();
        let encoded = jpeg::compress_progressive(
            &samples,
            641,
            643,
            jpeg::PixelFormat::Rgb,
            95,
            jpeg::Subsampling::S420,
        )?;
        fs::write(&source, &encoded)?;
        let output = embed(&source, &key, dir.path(), "hidden.JPEG")?;
        verify(&output)?;
        let saved = fs::read(output)?;
        let decoded = jpeg::decompress(&saved)?;
        assert_eq!((decoded.width, decoded.height), (641, 643));
        let src = jpeg::read_coefficients(&encoded)?;
        let dst = jpeg::read_coefficients(&saved)?;
        assert_eq!(src.quant_tables, dst.quant_tables);
        for (src, dst) in src.components.iter().zip(dst.components.iter()) {
            assert_eq!(src.blocks.len(), dst.blocks.len());
            for (before, after) in src.blocks.iter().zip(dst.blocks.iter()) {
                assert_eq!(before[0], after[0]);
                assert!(before.iter().zip(after).all(|(a, b)| a.abs_diff(*b) <= 1));
            }
        }
        Ok(())
    }
}
