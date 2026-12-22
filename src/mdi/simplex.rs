//! A small linear program solver in exact rational arithmetic. Floating point
//! stops too early on the tiny reduced costs of long runs. Its answer is
//! checked again by the caller, so a mistake here cannot make a wrong bound.

use num_bigint::BigInt;
use num_rational::BigRational as R;
use num_traits::{One, Signed, ToPrimitive, Zero};

fn rat(f: f64) -> R {
    R::from_float(f).unwrap_or_else(R::zero)
}

struct Tableau {
    d: Vec<Vec<R>>,
    basic: Vec<isize>,
    free: Vec<isize>,
    rows: usize,
    cols: usize,
}

impl Tableau {
    fn pivot(&mut self, r: usize, s: usize) {
        let inverse = self.d[r][s].recip();
        let pivot_row = self.d[r].clone();
        for (i, row) in self.d.iter_mut().enumerate() {
            if i == r || row[s].is_zero() {
                continue;
            }
            let f = &row[s] * &inverse;
            for (j, value) in row.iter_mut().enumerate() {
                if j != s && !pivot_row[j].is_zero() {
                    *value -= &pivot_row[j] * &f;
                }
            }
        }
        for (j, value) in self.d[r].iter_mut().enumerate() {
            if j != s {
                *value *= &inverse;
            }
        }
        for (i, row) in self.d.iter_mut().enumerate() {
            if i != r {
                row[s] = -(&row[s] * &inverse);
            }
        }
        self.d[r][s] = inverse;
        std::mem::swap(&mut self.basic[r], &mut self.free[s]);
    }

    /// Bland's rule, so it cannot cycle.
    fn run(&mut self, phase: usize) -> bool {
        let objective = if phase == 1 { self.rows + 1 } else { self.rows };
        for _ in 0..100_000 {
            let entering = (0..=self.cols)
                .filter(|&j| !(phase == 2 && self.free[j] == -1) && self.d[objective][j].is_negative())
                .min_by_key(|&j| self.free[j]);
            let Some(s) = entering else { return true };
            let mut best: Option<(R, usize)> = None;
            for i in 0..self.rows {
                if !self.d[i][s].is_positive() {
                    continue;
                }
                let q = &self.d[i][self.cols + 1] / &self.d[i][s];
                let better = best
                    .as_ref()
                    .is_none_or(|(value, r)| q < *value || (q == *value && self.basic[i] < self.basic[*r]));
                if better {
                    best = Some((q, i));
                }
            }
            let Some((_, r)) = best else { return false };
            self.pivot(r, s);
        }
        false
    }
}

/// Maximises `c·x` with `a·x <= b` and `x >= 0`.
pub(super) fn maximise(c: &[f64], a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let (m, n) = (b.len(), c.len());
    let mut t = Tableau {
        d: vec![vec![R::zero(); n + 2]; m + 2],
        basic: (0..m).map(|i| (n + i) as isize).collect(),
        free: (0..n as isize).chain([-1]).collect(),
        rows: m,
        cols: n,
    };
    for i in 0..m {
        for (j, value) in a[i].iter().enumerate() {
            t.d[i][j] = rat(*value);
        }
        t.d[i][n] = -R::from_integer(BigInt::one());
        t.d[i][n + 1] = rat(b[i]);
    }
    for (j, value) in c.iter().enumerate() {
        t.d[m][j] = rat(-value);
    }
    t.d[m + 1][n] = R::one();

    let r = (0..m).min_by(|&i, &j| t.d[i][n + 1].cmp(&t.d[j][n + 1]))?;
    if t.d[r][n + 1].is_negative() {
        t.pivot(r, n);
        if !t.run(1) || t.d[m + 1][n + 1].is_negative() {
            return None;
        }
        for i in 0..m {
            if t.basic[i] == -1 {
                let s = (0..=n).min_by(|&x, &y| t.d[i][x].cmp(&t.d[i][y]).then(t.free[x].cmp(&t.free[y])))?;
                t.pivot(i, s);
            }
        }
    }
    if !t.run(2) {
        return None;
    }
    let mut x = vec![0.0; n];
    for i in 0..m {
        if let Ok(var) = usize::try_from(t.basic[i]) {
            if var < n {
                x[var] = t.d[i][n + 1].to_f64()?;
            }
        }
    }
    Some(x)
}
