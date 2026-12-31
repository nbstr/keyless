//! Number literals, scanned as `Parser/lexer.c` scans them.
//!
//! Only two facts about a number reach the analysis: whether its value `== 0`
//! (`os.open(p, 0)` opens for reading) and whether it is imaginary (a complex
//! literal in a `case` pattern). Everything else here is about accepting and
//! rejecting exactly what CPython does: `012`, `1__0`, `1_`, `0x`, `0b2`, `1e`,
//! `1.real` and `1abc` are errors, while `00`, `09.5`, `09j`, `0x_1`, `1if`,
//! `1else` and `0x1for` (that is `0x1f or`) are not.

use super::lexer::Lexer;
use super::token::{Bad, Tok};

impl Lexer {
    /// The number at the cursor: a digit, or a `.` before a digit.
    pub(super) fn number(&mut self) -> Result<Tok, Bad> {
        let start = self.pos;
        let first = self.peek();
        self.pos += 1;
        if first == '.' {
            return self.fraction(start);
        }
        if first != '0' {
            self.decimal_tail()?;
            return self.after_integer(start);
        }
        match self.peek() {
            'x' | 'X' => self.radix(start, 16),
            'o' | 'O' => self.radix(start, 8),
            'b' | 'B' => self.radix(start, 2),
            _ => self.leading_zero(start),
        }
    }

    /// After `0`: more zeros, then a float or imaginary part, or the end. A
    /// nonzero digit is legal only if a `.`, `e` or `j` follows.
    fn leading_zero(&mut self, start: usize) -> Result<Tok, Bad> {
        loop {
            if self.peek() == '_' {
                self.pos += 1;
                if !self.peek().is_ascii_digit() {
                    return Err(Bad);
                }
            }
            if self.peek() != '0' {
                break;
            }
            self.pos += 1;
        }
        let mut nonzero = false;
        if self.peek().is_ascii_digit() {
            nonzero = true;
            self.pos += 1;
            self.decimal_tail()?;
        }
        match self.peek() {
            '.' => {
                self.pos += 1;
                self.fraction(start)
            }
            'e' | 'E' => self.exponent(start),
            'j' | 'J' => self.imaginary(start),
            _ if nonzero => Err(Bad),
            _ => {
                self.end_of_number()?;
                Ok(Tok::Num {
                    zero: true,
                    imag: false,
                })
            }
        }
    }

    fn after_integer(&mut self, start: usize) -> Result<Tok, Bad> {
        match self.peek() {
            '.' => {
                self.pos += 1;
                self.fraction(start)
            }
            'e' | 'E' => self.exponent(start),
            'j' | 'J' => self.imaginary(start),
            _ => {
                self.end_of_number()?;
                Ok(self.real(start))
            }
        }
    }

    /// `0x…`, `0o…`, `0b…`, with the cursor on the prefix letter.
    fn radix(&mut self, start: usize, radix: u32) -> Result<Tok, Bad> {
        self.pos += 1;
        loop {
            if self.peek() == '_' {
                self.pos += 1;
            }
            if !self.peek().is_digit(radix) {
                return Err(Bad);
            }
            while self.peek().is_digit(radix) {
                self.pos += 1;
            }
            if self.peek() != '_' {
                break;
            }
        }
        if radix < 10 && self.peek().is_ascii_digit() {
            return Err(Bad);
        }
        self.end_of_number()?;
        let digits = self.text(start + 2, self.pos);
        Ok(Tok::Num {
            zero: digits.chars().all(|c| c == '0' || c == '_'),
            imag: false,
        })
    }

    /// Digits with single underscores between them; the first digit is
    /// already consumed.
    fn decimal_tail(&mut self) -> Result<(), Bad> {
        loop {
            while self.peek().is_ascii_digit() {
                self.pos += 1;
            }
            if self.peek() != '_' {
                return Ok(());
            }
            self.pos += 1;
            if !self.peek().is_ascii_digit() {
                return Err(Bad);
            }
        }
    }

    /// After the `.` of a float.
    fn fraction(&mut self, start: usize) -> Result<Tok, Bad> {
        if self.peek().is_ascii_digit() {
            self.pos += 1;
            self.decimal_tail()?;
        }
        match self.peek() {
            'e' | 'E' => self.exponent(start),
            'j' | 'J' => self.imaginary(start),
            _ => {
                self.end_of_number()?;
                Ok(self.real(start))
            }
        }
    }

    /// An `e` after a mantissa. Without digits after it the number ends
    /// before the `e`, which is legal only where `else` follows (`1else`).
    fn exponent(&mut self, start: usize) -> Result<Tok, Bad> {
        let at_e = self.pos;
        self.pos += 1;
        if matches!(self.peek(), '+' | '-') {
            self.pos += 1;
            if !self.peek().is_ascii_digit() {
                return Err(Bad);
            }
        } else if !self.peek().is_ascii_digit() {
            self.pos = at_e;
            self.end_of_number()?;
            return Ok(self.real(start));
        }
        self.pos += 1;
        self.decimal_tail()?;
        if matches!(self.peek(), 'j' | 'J') {
            return self.imaginary(start);
        }
        self.end_of_number()?;
        Ok(self.real(start))
    }

    fn imaginary(&mut self, start: usize) -> Result<Tok, Bad> {
        self.pos += 1;
        self.end_of_number()?;
        let zero = self.is_zero(start, self.pos - 1);
        Ok(Tok::Num { zero, imag: true })
    }

    fn real(&self, start: usize) -> Tok {
        Tok::Num {
            zero: self.is_zero(start, self.pos),
            imag: false,
        }
    }

    /// Whether the decimal literal in `from..to` evaluates to zero, as
    /// `1e-400` does.
    fn is_zero(&self, from: usize, to: usize) -> bool {
        let digits: String = self.text(from, to).chars().filter(|&c| c != '_').collect();
        digits.parse::<f64>().is_ok_and(|v| v == 0.0)
    }

    /// `verify_end_of_number`: a letter straight after a number is an error,
    /// except where it starts a keyword that may follow one.
    fn end_of_number(&self) -> Result<(), Bad> {
        let c = self.peek();
        let ahead = |s: &str| s.chars().enumerate().all(|(i, ch)| self.at(i + 1) == ch);
        let keyword = match c {
            'a' => ahead("nd"),
            'e' => ahead("lse"),
            'f' => ahead("or"),
            'i' => matches!(self.at(1), 'f' | 'n' | 's'),
            'o' => ahead("r"),
            'n' => ahead("ot"),
            _ => false,
        };
        if !keyword && (c.is_ascii_alphanumeric() || c == '_') {
            return Err(Bad);
        }
        Ok(())
    }
}
