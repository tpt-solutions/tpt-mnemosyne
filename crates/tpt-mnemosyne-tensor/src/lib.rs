//! Tensor memory entries for `tpt-mnemosyne`.
//!
//! A tensor is a row-major `f64` matrix. It is stored as an ordinary entry of kind
//! [`KIND_TENSOR`], so it is sealed, signed and proved like any other entry.
//!
//! Payload layout, all big-endian:
//!
//! - rows (4), cols (4)
//! - `rows * cols` values, each as the IEEE-754 bit pattern (8 bytes)
//!
//! Values are stored by bit pattern, so NaN payloads and signed zeros survive a
//! round trip exactly. That keeps the Merkle root deterministic across platforms.
//!
//! Reading a matrix copies its values into a `Vec<f64>`. The payload is big-endian
//! bytes, and viewing it as `&[f64]` without a copy would need `unsafe` (this
//! workspace forbids it) or a native-endian layout. [`Matrix::view`] then borrows
//! that buffer as a [`DenseView`] from `tpt-ml-proven-core`, without a further copy.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

use tpt_ml_proven_core::{DenseView, ShapeError};
use tpt_mnemosyne_core::{AgentId, MemoryEntry, SessionId};

/// Entry kind for a tensor payload.
pub const KIND_TENSOR: u16 = 3;

/// Errors from building or reading a tensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TensorError {
    /// The data length does not match `rows * cols`.
    Shape(ShapeError),
    /// The payload is not a canonical tensor encoding.
    Malformed,
    /// The entry is not of kind [`KIND_TENSOR`].
    WrongKind(u16),
}

impl fmt::Display for TensorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TensorError::Shape(e) => write!(f, "tensor shape: {e}"),
            TensorError::Malformed => f.write_str("malformed tensor payload"),
            TensorError::WrongKind(k) => write!(f, "entry kind {k} is not a tensor"),
        }
    }
}

impl std::error::Error for TensorError {}

/// A row-major `f64` matrix.
#[derive(Clone, Debug, PartialEq)]
pub struct Matrix {
    rows: usize,
    cols: usize,
    data: Vec<f64>,
}

impl Matrix {
    /// Builds a matrix from row-major data. `data.len()` must equal `rows * cols`.
    pub fn new(rows: usize, cols: usize, data: Vec<f64>) -> Result<Self, TensorError> {
        // Checking through the view keeps one definition of a valid shape.
        DenseView::new(&data, rows, cols).map_err(TensorError::Shape)?;
        Ok(Self { rows, cols, data })
    }

    /// Number of rows.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Number of columns.
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// The row-major values.
    pub fn data(&self) -> &[f64] {
        &self.data
    }

    /// A borrowed `tpt-ml-proven` view over the values. No copy is made.
    pub fn view(&self) -> DenseView<'_, f64> {
        // `new` validated the shape, so this cannot fail.
        DenseView::new(&self.data, self.rows, self.cols).expect("shape was checked at construction")
    }
}

/// Canonical payload bytes for `m`.
pub fn encode(m: &Matrix) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 * m.data.len());
    out.extend_from_slice(&(m.rows as u32).to_be_bytes());
    out.extend_from_slice(&(m.cols as u32).to_be_bytes());
    for v in &m.data {
        out.extend_from_slice(&v.to_bits().to_be_bytes());
    }
    out
}

/// Reads a matrix from `payload`. Fails unless the payload is exactly one encoding.
pub fn decode(payload: &[u8]) -> Result<Matrix, TensorError> {
    let rows = u32::from_be_bytes(
        payload
            .get(0..4)
            .ok_or(TensorError::Malformed)?
            .try_into()
            .unwrap(),
    );
    let cols = u32::from_be_bytes(
        payload
            .get(4..8)
            .ok_or(TensorError::Malformed)?
            .try_into()
            .unwrap(),
    );
    let body = &payload[8..];
    let n = (rows as usize)
        .checked_mul(cols as usize)
        .ok_or(TensorError::Malformed)?;
    if body.len() != n.checked_mul(8).ok_or(TensorError::Malformed)? {
        return Err(TensorError::Malformed);
    }
    let data = body
        .chunks_exact(8)
        .map(|c| {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            f64::from_bits(u64::from_be_bytes(b))
        })
        .collect();
    Matrix::new(rows as usize, cols as usize, data)
}

/// Builds a tensor entry written by `agent` in `session`.
pub fn entry(timestamp: u64, agent: AgentId, session: SessionId, m: &Matrix) -> MemoryEntry {
    MemoryEntry::new(timestamp, agent, session, KIND_TENSOR, encode(m))
}

/// Reads the matrix out of a tensor entry. Refuses entries of any other kind.
pub fn matrix_of(e: &MemoryEntry) -> Result<Matrix, TensorError> {
    if e.kind != KIND_TENSOR {
        return Err(TensorError::WrongKind(e.kind));
    }
    decode(&e.payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_ml_proven_core::ArrayView;
    use tpt_mnemosyne_core::MemoryLog;

    const AGENT: AgentId = AgentId([1; 32]);
    const SESSION: SessionId = SessionId([2; 16]);

    fn m23() -> Matrix {
        Matrix::new(2, 3, vec![1.0, 2.0, 3.0, -4.5, 0.0, 6.25]).unwrap()
    }

    #[test]
    fn a_matrix_round_trips_through_its_payload() {
        let m = m23();
        assert_eq!(decode(&encode(&m)).unwrap(), m);
    }

    #[test]
    fn the_view_reads_row_major_values() {
        let m = m23();
        let v = m.view();
        assert_eq!((v.rows(), v.cols()), (2, 3));
        assert_eq!(v.get(0, 2), 3.0);
        assert_eq!(v.get(1, 0), -4.5);
        assert_eq!(v.row_slice(1).unwrap(), &[-4.5, 0.0, 6.25]);
    }

    #[test]
    fn nan_bit_patterns_and_negative_zero_survive() {
        let nan = f64::from_bits(0x7ff8_0000_0000_1234);
        let m = Matrix::new(1, 3, vec![nan, -0.0, f64::INFINITY]).unwrap();
        let back = decode(&encode(&m)).unwrap();
        assert_eq!(back.data()[0].to_bits(), nan.to_bits());
        assert_eq!(back.data()[1].to_bits(), (-0.0f64).to_bits());
        assert_eq!(encode(&back), encode(&m), "the same bytes every time");
    }

    #[test]
    fn a_shape_that_does_not_match_the_data_is_refused() {
        assert!(matches!(
            Matrix::new(2, 2, vec![1.0; 3]),
            Err(TensorError::Shape(_))
        ));
    }

    #[test]
    fn malformed_payloads_are_refused() {
        let good = encode(&m23());
        assert_eq!(decode(&[]), Err(TensorError::Malformed));
        assert_eq!(
            decode(&good[..good.len() - 1]),
            Err(TensorError::Malformed),
            "truncated"
        );
        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(decode(&extra), Err(TensorError::Malformed), "trailing byte");
        // A huge claimed shape with no data must not allocate or panic.
        let mut lie = vec![0xff; 8];
        lie.extend_from_slice(&[]);
        assert_eq!(decode(&lie), Err(TensorError::Malformed));
    }

    #[test]
    fn a_tensor_entry_is_sealed_and_proved_like_any_other() {
        let mut log = MemoryLog::new();
        log.append(MemoryEntry::new(0, AGENT, SESSION, 0, b"a note".to_vec()));
        log.append(entry(1, AGENT, SESSION, &m23()));
        let proof = log.prove(1).unwrap();
        assert!(proof.verify());
        assert_eq!(matrix_of(&proof.entry).unwrap(), m23());
    }

    #[test]
    fn matrix_of_refuses_a_non_tensor_entry() {
        let e = MemoryEntry::new(0, AGENT, SESSION, 0, encode(&m23()));
        assert_eq!(matrix_of(&e), Err(TensorError::WrongKind(0)));
    }
}
