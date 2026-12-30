//! The checked read of the device's random generator.
//!
//! The device's key is made from its generator at every boot, and so is
//! every serial number it issues. A generator can fail in ways the chip
//! reports and does not act on: the STM32F4's sets a flag, a seed error or a
//! clock error, and leaves the recovery and the checks to software
//! ([the research of 2026-12-21, §2.5](../../../docs/research/2026-12-21-hsm-practice-and-option-bytes.md#25-the-random-generator)).
//! [`Checked`] is that software, and the firmware and the simulator both
//! read their generator through it:
//!
//! - every word is compared with the one before it, the continuous test the
//!   manual leaves to software: a word that repeats the one before it
//!   refuses the read, for good;
//! - every fault is recovered as the manual asks, by resetting the
//!   generator and not using the first word after it, and counted: past
//!   [`MAX_RESETS`] the read is refused, for good;
//! - what the generator did is a [`GeneratorReport`], which the read that
//!   passed gives back, and the device's first audit record carries
//!   ([`crate::audit`]).
//!
//! What this is not: a proof that the generator is healthy. A word that
//! differs from the one before it can still be predictable, and a generator
//! that never faults can still be biased; the statistical tests that would
//! find either are not made here. This finds a generator that is stuck, or
//! that is asking to be reset, and refuses to make a key from it.
//!
//! A refusal is kept until the device is reset: a generator that failed one
//! of these tests is not drawn from again, not for a serial number either.

use core::mem::take;

use alloc::boxed::Box;

/// A fault the generator reports instead of a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The noise source or its seed: the word in the register is not to be
    /// used, and the generator is to be reset.
    Seed,
    /// The generator's clock is wrong: no word is to be trusted until the
    /// generator is reset.
    Clock,
}

/// One word of a generator, and the way back after a fault.
///
/// The source is the part that knows the generator: a peripheral's
/// registers, the operating system's generator. It reports a fault; it does
/// not recover from one unseen, and it never decides whether a word is
/// good: that is [`Checked`]'s.
pub trait WordSource {
    /// The next word, or the fault the generator reports instead of one.
    fn next_word(&mut self) -> Result<u32, Fault>;

    /// Reset the generator, as its manual asks after a fault. What the
    /// first word after the reset is for is [`Checked`]'s: it reads that
    /// word and does not use it, so that a fault in it is counted too.
    fn recover(&mut self);

    /// Which generator this is, for the device's audit record: a name
    /// compiled into the binary, never one made at run time.
    fn source(&self) -> &'static str;
}

impl<T: WordSource + ?Sized> WordSource for Box<T> {
    fn next_word(&mut self) -> Result<u32, Fault> {
        (**self).next_word()
    }
    fn recover(&mut self) {
        (**self).recover()
    }
    fn source(&self) -> &'static str {
        (**self).source()
    }
}

/// Why a read was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A word was the one before it.
    RepeatedWord,
    /// The generator reported a fault after it had already been reset
    /// [`MAX_RESETS`] times.
    TooManyResets,
}

impl Refusal {
    /// The reason in words, for the console and the display.
    pub const fn reason(&self) -> &'static str {
        match self {
            Refusal::RepeatedWord => "a word repeated the one before it",
            Refusal::TooManyResets => {
                "it reported a fault after being reset more times than allowed"
            }
        }
    }
}

/// One word of a checked read, and what the generator did so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word {
    pub value: u32,
    pub generator: GeneratorReport,
}

/// How many times the generator is reset before a further fault refuses
/// the read. A healthy generator asks for none; one that faults on every
/// word is refused before a key of eight words is made.
pub const MAX_RESETS: u32 = 3;

/// What the generator did while a key was made from it: what the device's
/// audit record says of its key.
///
/// It is given only by a read that passed the continuous test
/// ([`Checked::word`], [`Checked::fill_bytes`]): a refused one gives its
/// refusal instead. It holds nothing of the key: the words are not in it,
/// and no hash of them is either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneratorReport {
    /// Which generator, as the source names it.
    pub source: &'static str,
    /// The resets made before and during the read, since the device started.
    pub resets: u32,
}

/// A generator read through the checks the manual leaves to software.
///
/// The words are handed out in order, each compared with the one before it.
/// A fault is recovered, by a reset and a word not used, and counted; past
/// [`MAX_RESETS`] the read is refused. A refusal is kept: every read after
/// it is refused, whatever the generator would say.
pub struct Checked<W: WordSource> {
    source: W,
    /// The last word handed out.
    previous: Option<u32>,
    resets: u32,
    refused: Option<Refusal>,
}

impl<W: WordSource> Checked<W> {
    pub fn new(source: W) -> Self {
        Checked {
            source,
            previous: None,
            resets: 0,
            refused: None,
        }
    }

    /// One word, checked against the one before it, and what the generator
    /// did so far.
    pub fn word(&mut self) -> Result<Word, Refusal> {
        if let Some(why) = self.refused {
            return Err(why);
        }
        let word = self.draw()?;
        if self.previous == Some(word) {
            return Err(self.refuse(Refusal::RepeatedWord));
        }
        self.previous = Some(word);
        Ok(Word {
            value: word,
            generator: self.report(),
        })
    }

    /// Fill `out` with checked words, each written with its first byte
    /// first; a last word that does not fit gives its first bytes. What the
    /// generator did comes back with them, for the device's audit record.
    /// A read that is refused leaves `out` all zero: the words that passed
    /// are not a key, and are not left as if they were part of one.
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<GeneratorReport, Refusal> {
        if let Err(why) = self.fill_checked(out) {
            out.fill(0);
            return Err(why);
        }
        Ok(self.report())
    }

    fn fill_checked(&mut self, out: &mut [u8]) -> Result<(), Refusal> {
        for chunk in out.chunks_mut(4) {
            let word = self.word()?.value;
            for (slot, byte) in chunk.iter_mut().zip(word.to_be_bytes()) {
                *slot = byte;
            }
        }
        Ok(())
    }

    /// The resets made so far, since the device started.
    pub fn resets(&self) -> u32 {
        self.resets
    }

    /// Why the generator was refused, if it was; every read is refused
    /// from then on.
    pub fn refusal(&self) -> Option<Refusal> {
        self.refused
    }

    /// What the generator did so far. Called only on the way back from a
    /// read that passed, where it is the record of that read.
    fn report(&self) -> GeneratorReport {
        GeneratorReport {
            source: self.source.source(),
            resets: self.resets,
        }
    }

    /// One word, recovering from a fault as the manual asks, at most
    /// [`MAX_RESETS`] times.
    fn draw(&mut self) -> Result<u32, Refusal> {
        // The first word after a reset is read here and not used.
        let mut discard = false;
        loop {
            match self.source.next_word() {
                Ok(word) => {
                    if take(&mut discard) {
                        continue;
                    }
                    return Ok(word);
                }
                Err(_) => {
                    if self.resets >= MAX_RESETS {
                        return Err(self.refuse(Refusal::TooManyResets));
                    }
                    self.resets += 1;
                    self.source.recover();
                    discard = true;
                }
            }
        }
    }

    fn refuse(&mut self, why: Refusal) -> Refusal {
        self.refused = Some(why);
        why
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use zeroize::Zeroizing;

    /// A generator with a script: each line a word to hand out or a fault
    /// to raise. Past the script it hands out a word that differs from the
    /// last, so that a test that reads more than it scripted sees what it
    /// reads. It counts what it was asked and how many times it was reset.
    struct Scripted {
        script: VecDeque<Result<u32, Fault>>,
        name: &'static str,
        asked: u32,
        resets: u32,
    }

    impl Scripted {
        fn new(name: &'static str, script: impl IntoIterator<Item = Result<u32, Fault>>) -> Self {
            Scripted {
                script: script.into_iter().collect(),
                name,
                asked: 0,
                resets: 0,
            }
        }

        fn words(iter: impl IntoIterator<Item = u32>) -> Vec<Result<u32, Fault>> {
            iter.into_iter().map(Ok).collect()
        }
    }

    impl WordSource for Scripted {
        fn next_word(&mut self) -> Result<u32, Fault> {
            self.asked += 1;
            match self.script.pop_front() {
                Some(step) => step,
                None => Ok(0x1000 + self.asked),
            }
        }
        fn recover(&mut self) {
            self.resets += 1;
        }
        fn source(&self) -> &'static str {
            self.name
        }
    }

    /// What the generator was asked, and how often it was reset.
    fn asked_and_resets(generator: &Checked<Scripted>) -> (u32, u32) {
        (generator.source.asked, generator.source.resets)
    }

    #[test]
    fn a_healthy_generator_passes_and_says_so() {
        let source = Scripted::new("test-words", Scripted::words(1..=8));
        let mut generator = Checked::new(source);
        let mut seed = Zeroizing::new([0u8; 32]);
        let report = generator
            .fill_bytes(&mut seed[..])
            .expect("a healthy generator is read");
        // The words as they came, each with its first byte first.
        let expected: Vec<u8> = (1u32..=8).flat_map(u32::to_be_bytes).collect();
        assert_eq!(&seed[..], &expected[..]);
        assert_eq!(
            asked_and_resets(&generator),
            (8, 0),
            "each word once, and no reset"
        );
        assert_eq!(generator.resets(), 0);
        assert_eq!(generator.refusal(), None);
        // And it says so: the read gives back what the generator did.
        assert_eq!(
            report,
            GeneratorReport {
                source: "test-words",
                resets: 0,
            }
        );
    }

    #[test]
    fn a_repeated_word_is_refused_and_stays_refused() {
        // A generator that gets stuck on its third word, and would say good
        // words again after it.
        let source = Scripted::new(
            "test-words",
            [
                Ok(1),
                Ok(2),
                Ok(2),
                Ok(3),
                Ok(4),
                Ok(5),
                Ok(6),
                Ok(7),
                Ok(8),
                Ok(9),
            ],
        );
        let mut generator = Checked::new(source);
        let mut seed = Zeroizing::new([0xFFu8; 32]);
        let refused = generator.fill_bytes(&mut seed[..]);
        assert_eq!(refused, Err(Refusal::RepeatedWord));
        // Nothing of the read is left behind: the two words that passed
        // are not a key, and are not kept as if they were something.
        assert_eq!(&seed[..], &[0u8; 32]);
        assert_eq!(generator.refusal(), Some(Refusal::RepeatedWord));
        assert_eq!(
            asked_and_resets(&generator),
            (3, 0),
            "the read stopped at the repeated word"
        );
        // The refusal is kept: the good words it would say now are not read.
        assert_eq!(generator.word(), Err(Refusal::RepeatedWord));
        assert_eq!(
            asked_and_resets(&generator),
            (3, 0),
            "and the generator was not asked again"
        );
    }

    #[test]
    fn a_fault_is_recovered_by_a_reset_and_a_word_not_used() {
        // A seed error after the first word; the word after the reset is
        // the same as the word before it, and is neither used nor compared.
        let source = Scripted::new(
            "test-words",
            [
                Ok(1),
                Err(Fault::Seed),
                Ok(1),
                Ok(2),
                Ok(3),
                Ok(4),
                Ok(5),
                Ok(6),
                Ok(7),
                Ok(8),
            ],
        );
        let mut generator = Checked::new(source);
        let mut words = [0u32; 8];
        let mut last = None;
        for word in &mut words {
            last = Some(generator.word().expect("the read goes on"));
            *word = last.unwrap().value;
        }
        assert_eq!(words, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(asked_and_resets(&generator), (10, 1));
        assert_eq!(generator.resets(), 1);
        // A reset is not a refusal: it is counted and said, by the read.
        assert_eq!(
            last.unwrap().generator,
            GeneratorReport {
                source: "test-words",
                resets: 1,
            }
        );
    }

    #[test]
    fn the_word_after_a_reset_is_compared_with_the_one_before_it() {
        // The continuous test does not begin again at a reset: a word that
        // repeats the last one used is a repeated word.
        let source = Scripted::new("test-words", [Ok(5), Err(Fault::Clock), Ok(9), Ok(5)]);
        let mut generator = Checked::new(source);
        assert_eq!(generator.word().unwrap().value, 5);
        assert_eq!(generator.word(), Err(Refusal::RepeatedWord));
        assert_eq!(generator.resets(), 1);
    }

    #[test]
    fn a_fault_in_the_word_after_a_reset_is_counted_too() {
        // Fault, reset; the word to throw away faults, so reset again; then
        // the word to throw away, then a good one.
        let source = Scripted::new(
            "test-words",
            [Err(Fault::Seed), Err(Fault::Seed), Ok(0xDEAD), Ok(7), Ok(8)],
        );
        let mut generator = Checked::new(source);
        assert_eq!(generator.word().unwrap().value, 7);
        assert_eq!(
            asked_and_resets(&generator),
            (4, 2),
            "every fault made its reset"
        );
        assert_eq!(generator.resets(), 2);
    }

    #[test]
    fn more_resets_than_the_bound_is_refused() {
        // A generator that reports a clock error every time it is asked.
        let source = Scripted::new("test-words", vec![Err(Fault::Clock); 20]);
        let mut generator = Checked::new(source);
        let refused = generator.word();
        assert_eq!(refused, Err(Refusal::TooManyResets));
        // Each reset asked for one word to throw away, and the fault past
        // the bound is the one that refused: not one reset more.
        assert_eq!(asked_and_resets(&generator), (MAX_RESETS + 1, MAX_RESETS));
        assert_eq!(generator.resets(), MAX_RESETS);
        // Kept: the generator is not asked again, whatever it would say.
        assert_eq!(generator.word(), Err(Refusal::TooManyResets));
        assert_eq!(asked_and_resets(&generator), (MAX_RESETS + 1, MAX_RESETS));
    }

    #[test]
    fn resets_add_up_over_the_life_of_the_device() {
        // One fault in each read is recovered; the fourth, over three reads,
        // is one past the bound.
        let source = Scripted::new(
            "test-words",
            [
                Err(Fault::Seed),
                Ok(0),
                Ok(1),
                Err(Fault::Seed),
                Ok(0),
                Ok(2),
                Err(Fault::Seed),
                Ok(0),
                Ok(3),
                Err(Fault::Seed),
            ],
        );
        let mut generator = Checked::new(source);
        assert_eq!(generator.word().unwrap().value, 1);
        assert_eq!(generator.word().unwrap().value, 2);
        assert_eq!(generator.word().unwrap().value, 3);
        assert_eq!(generator.resets(), MAX_RESETS);
        assert_eq!(generator.word(), Err(Refusal::TooManyResets));
    }

    #[test]
    fn a_read_that_is_not_whole_words_takes_the_first_bytes_of_the_last() {
        let source = Scripted::new("test-words", Scripted::words([0x01020304, 0x05060708]));
        let mut generator = Checked::new(source);
        let mut out = [0u8; 6];
        generator.fill_bytes(&mut out).expect("a healthy read");
        assert_eq!(out, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let mut empty = [0u8; 0];
        assert_eq!(
            generator.fill_bytes(&mut empty),
            Ok(GeneratorReport {
                source: "test-words",
                resets: 0
            })
        );
    }

    #[test]
    fn a_source_behind_a_box_is_a_source() {
        // The firmware and the simulator hold their generator behind a box.
        let boxed: Box<dyn WordSource + Send> =
            Box::new(Scripted::new("boxed", Scripted::words(1..=8)));
        let mut generator = Checked::new(boxed);
        assert_eq!(generator.word().unwrap().value, 1);
        assert_eq!(generator.source.source(), "boxed");
    }

    #[test]
    fn a_refusal_says_why_in_words() {
        assert_eq!(
            Refusal::RepeatedWord.reason(),
            "a word repeated the one before it"
        );
        assert_eq!(
            Refusal::TooManyResets.reason(),
            "it reported a fault after being reset more times than allowed"
        );
        let _: String = format!("{:?}", Fault::Seed);
    }
}
