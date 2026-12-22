//! Interval arithmetic on `f64` with outward rounding.
//!
//! IEEE 754 defines `+ - * /` and `sqrt` as correctly rounded to the nearest
//! value, so the true result of one operation lies between the neighbours of
//! the computed value. Every operation here widens its result by one step in
//! each direction. `ln` and `exp` do not use the platform math library (it
//! gives no error guarantee); they are power series with an explicit bound on
//! the dropped terms.

/// A closed interval `[lo, hi]` that contains the true value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct I {
    /// Lower end.
    pub lo: f64,
    /// Upper end.
    pub hi: f64,
}

impl I {
    fn wide(lo: f64, hi: f64) -> I {
        if lo.is_nan() || hi.is_nan() {
            return I {
                lo: f64::NEG_INFINITY,
                hi: f64::INFINITY,
            };
        }
        I {
            lo: lo.next_down(),
            hi: hi.next_up(),
        }
    }

    /// The exact value of a finite `f64`.
    pub fn point(x: f64) -> I {
        I { lo: x, hi: x }
    }

    /// An integer. Above 2^53 it is widened to stay correct.
    pub fn int(n: u64) -> I {
        let x = n as f64;
        if n <= (1 << 53) {
            I::point(x)
        } else {
            I::wide(x, x)
        }
    }

    /// Square root (negative parts are treated as zero).
    pub fn sqrt(self) -> I {
        let r = I::wide(self.lo.max(0.0).sqrt(), self.hi.max(0.0).sqrt());
        I {
            lo: r.lo.max(0.0),
            hi: r.hi,
        }
    }

    /// `max(x, 0)`.
    pub fn max0(self) -> I {
        I {
            lo: self.lo.max(0.0),
            hi: self.hi.max(0.0),
        }
    }

    /// Natural logarithm. The argument must be positive.
    pub fn ln(self) -> I {
        let lo = if self.lo > 0.0 {
            ln_point(self.lo).lo
        } else {
            f64::NEG_INFINITY
        };
        let hi = if self.hi > 0.0 {
            ln_point(self.hi).hi
        } else {
            f64::NEG_INFINITY
        };
        I { lo, hi }
    }

    /// Base 2 logarithm. The argument must be positive.
    pub fn log2(self) -> I {
        self.ln() / ln2()
    }

    /// Exponential function.
    pub fn exp(self) -> I {
        I {
            lo: exp_point(self.lo).lo.max(0.0),
            hi: exp_point(self.hi).hi,
        }
    }
}

impl std::ops::Add for I {
    type Output = I;
    fn add(self, o: I) -> I {
        I::wide(self.lo + o.lo, self.hi + o.hi)
    }
}

impl std::ops::Sub for I {
    type Output = I;
    fn sub(self, o: I) -> I {
        I::wide(self.lo - o.hi, self.hi - o.lo)
    }
}

impl std::ops::Neg for I {
    type Output = I;
    fn neg(self) -> I {
        I {
            lo: -self.hi,
            hi: -self.lo,
        }
    }
}

impl std::ops::Mul for I {
    type Output = I;
    fn mul(self, o: I) -> I {
        let p = [self.lo * o.lo, self.lo * o.hi, self.hi * o.lo, self.hi * o.hi];
        if p.iter().any(|x| x.is_nan()) {
            return I::wide(f64::NAN, f64::NAN);
        }
        I::wide(
            p.iter().copied().fold(f64::INFINITY, f64::min),
            p.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        )
    }
}

impl std::ops::Div for I {
    type Output = I;
    fn div(self, o: I) -> I {
        if o.lo <= 0.0 && o.hi >= 0.0 {
            return I::wide(f64::NAN, f64::NAN);
        }
        let p = [self.lo / o.lo, self.lo / o.hi, self.hi / o.lo, self.hi / o.hi];
        if p.iter().any(|x| x.is_nan()) {
            return I::wide(f64::NAN, f64::NAN);
        }
        I::wide(
            p.iter().copied().fold(f64::INFINITY, f64::min),
            p.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        )
    }
}

/// `2·atanh(t) = 2·Σ t^(2k+1)/(2k+1)` for `|t| <= 1/3`.
fn atanh2(t: I) -> I {
    const TERMS: u64 = 36;
    let t2 = t * t;
    let mut power = t;
    let mut sum = I::point(0.0);
    for k in 0..TERMS {
        sum = sum + power / I::int(2 * k + 1);
        power = power * t2;
    }
    // The dropped terms are at most |t^(2N+1)| / (1 - t^2) in total.
    let worst = power.lo.abs().max(power.hi.abs());
    let rest = I::point(worst) / (I::point(1.0) - t2);
    let sum = sum
        + I {
            lo: -rest.hi,
            hi: rest.hi,
        };
    sum * I::point(2.0)
}

/// ln 2 = 2·atanh(1/3).
pub fn ln2() -> I {
    atanh2(I::point(1.0) / I::point(3.0))
}

fn ln_point(x: f64) -> I {
    if x.is_infinite() {
        return I {
            lo: f64::MAX,
            hi: f64::INFINITY,
        };
    }
    // x = m · 2^e with m in [0.75, 1.5). Halving and doubling are exact.
    let (mut m, mut e) = (x, 0i32);
    while m >= 1.5 {
        m /= 2.0;
        e += 1;
    }
    while m < 0.75 {
        m *= 2.0;
        e -= 1;
    }
    let m = I::point(m);
    let t = (m - I::point(1.0)) / (m + I::point(1.0));
    atanh2(t) + I::point(f64::from(e)) * ln2()
}

fn exp_point(x: f64) -> I {
    if x > 700.0 {
        return I {
            lo: 0.0,
            hi: f64::INFINITY,
        };
    }
    if x < -700.0 {
        return I {
            lo: 0.0,
            hi: f64::MIN_POSITIVE,
        };
    }
    // exp(x) = exp(r)^(2^k) with |r| <= 1/2.
    let (mut r, mut k) = (x, 0);
    while r.abs() > 0.5 {
        r /= 2.0;
        k += 1;
    }
    let r = I::point(r);
    let mut term = I::point(1.0);
    let mut sum = I::point(1.0);
    for n in 1..24 {
        term = term * r / I::int(n);
        sum = sum + term;
    }
    // For |r| <= 1/2 the dropped terms add up to less than the last term.
    let worst = term.lo.abs().max(term.hi.abs());
    sum = sum + I { lo: -worst, hi: worst };
    for _ in 0..k {
        sum = sum * sum;
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(i: I, want: f64) {
        // `want` comes from the platform library, which is within one step.
        assert!(
            i.lo <= want.next_up() && want.next_down() <= i.hi,
            "{i:?} misses {want}"
        );
        assert!(i.hi - i.lo <= 1e-10 * want.abs().max(1.0), "{i:?} is too wide");
    }

    #[test]
    fn functions_enclose_the_value() {
        for x in [1e-30, 1e-10, 0.3, 0.75, 1.0, 1.4999, 2.0, 31e10, 1e300] {
            check(I::point(x).ln(), x.ln());
            check(I::point(x).log2(), x.log2());
        }
        for x in [-20.0, -0.5, -0.05, 0.0, 0.1, 0.5, 2.0, 10.0] {
            check(I::point(x).exp(), f64::exp(x));
        }
        // 0.1 + 0.2 is not 0.3 in f64, the interval holds the exact sum.
        let s = I::point(0.1) + I::point(0.2);
        assert!(s.lo < s.hi && s.lo <= 0.3 && 0.30000000000000004 <= s.hi);
    }
}
