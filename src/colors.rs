use std::fmt::Display;
use std::io::{self, Write};
use termcolor::{Color, ColorSpec, StandardStream, WriteColor};

/// Style for field labels (Bold Green)
pub fn label() -> ColorSpec {
    let mut spec = ColorSpec::new();
    spec.set_fg(Some(Color::Green)).set_bold(true);
    spec
}

/// Style for data values (White)
pub fn value() -> ColorSpec {
    let mut spec = ColorSpec::new();
    spec.set_fg(Some(Color::White));
    spec
}

/// Style for STUN protocol highlights (Bold Yellow)
pub fn stun() -> ColorSpec {
    let mut spec = ColorSpec::new();
    spec.set_fg(Some(Color::Yellow)).set_bold(true);
    spec
}

/// Style for errors or warnings (Bold Red)
pub fn alert() -> ColorSpec {
    let mut spec = ColorSpec::new();
    spec.set_fg(Some(Color::Red)).set_bold(true);
    spec
}

/// Helper function to print a colored "Label: Value" pair cleanly
pub fn print_field<T: Display>(
    stdout: &mut StandardStream,
    label_text: &str,
    val: T,
) -> io::Result<()> {
    stdout.set_color(&label())?;
    write!(stdout, "{}", label_text)?;

    stdout.set_color(&value())?;
    write!(stdout, "{}", val)?;

    stdout.reset()?;
    Ok(())
}
