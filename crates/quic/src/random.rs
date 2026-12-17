use boring::rand::rand_bytes;

pub(crate) fn fill(bytes: &mut [u8]) {
    rand_bytes(bytes).expect("the system random number generator is unavailable");
}

pub(crate) fn next_u64() -> u64 {
    let mut bytes = [0u8; 8];
    fill(&mut bytes);
    u64::from_ne_bytes(bytes)
}

#[derive(Clone, Debug)]
pub(crate) struct Pcg32 {
    state: u64,
}

impl Pcg32 {
    const MULTIPLIER: u64 = 6_364_136_223_846_793_005;
    const INCREMENT: u64 = 1_442_695_040_888_963_407;

    pub(crate) fn seeded(seed: u64) -> Self {
        let mut generator = Self { state: 0 };
        generator.step();
        generator.state = generator.state.wrapping_add(seed);
        generator.step();
        generator
    }

    pub(crate) fn from_entropy() -> Self {
        Self::seeded(next_u64())
    }

    fn step(&mut self) {
        self.state = self
            .state
            .wrapping_mul(Self::MULTIPLIER)
            .wrapping_add(Self::INCREMENT);
    }

    pub(crate) fn next_u32(&mut self) -> u32 {
        let previous = self.state;
        self.step();
        let value = (((previous >> 18) ^ previous) >> 27) as u32;
        value.rotate_right((previous >> 59) as u32)
    }

    pub(crate) fn below(&mut self, upper_bound: u32) -> u32 {
        debug_assert!(upper_bound > 0);
        ((u64::from(self.next_u32()) * u64::from(upper_bound)) >> 32) as u32
    }
}
