//! Synthetic payroll dataset and scoped computation primitives (C1 demo workload).
//!
//! All records are synthetic. The point of the demo is scope enforcement:
//! - `FullRaw` scope may return individual payroll records as well as aggregates.
//! - `AggregateOnly` scope returns ONLY aggregate statistics (`ScopeViolation` on raw export).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayrollRow {
    pub employee_id: String,
    pub employee_name: String,
    pub department: String,
    pub region: String,
    pub base_salary: u64,
    pub bonus: u64,
    pub tax_id_last4: String,
}

pub fn sample_payroll_dataset() -> Vec<PayrollRow> {
    vec![
        PayrollRow {
            employee_id: "E-1001".into(),
            employee_name: "Asha Rao".into(),
            department: "Engineering".into(),
            region: "IN-KA".into(),
            base_salary: 1_850_000,
            bonus: 220_000,
            tax_id_last4: "4412".into(),
        },
        PayrollRow {
            employee_id: "E-1002".into(),
            employee_name: "Vikram Menon".into(),
            department: "Engineering".into(),
            region: "IN-KA".into(),
            base_salary: 2_120_000,
            bonus: 310_000,
            tax_id_last4: "9034".into(),
        },
        PayrollRow {
            employee_id: "E-1003".into(),
            employee_name: "Meera Kulkarni".into(),
            department: "Finance".into(),
            region: "IN-MH".into(),
            base_salary: 1_640_000,
            bonus: 180_000,
            tax_id_last4: "2278".into(),
        },
        PayrollRow {
            employee_id: "E-1004".into(),
            employee_name: "Daniel Osei".into(),
            department: "Data".into(),
            region: "GB-LND".into(),
            base_salary: 2_450_000,
            bonus: 400_000,
            tax_id_last4: "5519".into(),
        },
        PayrollRow {
            employee_id: "E-1005".into(),
            employee_name: "Sofia Lindqvist".into(),
            department: "Data".into(),
            region: "SE-STO".into(),
            base_salary: 2_310_000,
            bonus: 290_000,
            tax_id_last4: "8841".into(),
        },
        PayrollRow {
            employee_id: "E-1006".into(),
            employee_name: "Rohan Desai".into(),
            department: "Support".into(),
            region: "IN-MH".into(),
            base_salary: 1_120_000,
            bonus: 90_000,
            tax_id_last4: "1187".into(),
        },
        PayrollRow {
            employee_id: "E-1007".into(),
            employee_name: "Hannah Kim".into(),
            department: "Finance".into(),
            region: "US-NY".into(),
            base_salary: 2_760_000,
            bonus: 520_000,
            tax_id_last4: "6620".into(),
        },
        PayrollRow {
            employee_id: "E-1008".into(),
            employee_name: "Arjun Nair".into(),
            department: "Engineering".into(),
            region: "IN-KA".into(),
            base_salary: 1_740_000,
            bonus: 200_000,
            tax_id_last4: "3305".into(),
        },
        PayrollRow {
            employee_id: "E-1009".into(),
            employee_name: "Clara Dubois".into(),
            department: "Operations".into(),
            region: "FR-PAR".into(),
            base_salary: 1_390_000,
            bonus: 130_000,
            tax_id_last4: "7719".into(),
        },
        PayrollRow {
            employee_id: "E-1010".into(),
            employee_name: "Kabir Shah".into(),
            department: "Operations".into(),
            region: "IN-GJ".into(),
            base_salary: 1_260_000,
            bonus: 110_000,
            tax_id_last4: "2950".into(),
        },
        PayrollRow {
            employee_id: "E-1011".into(),
            employee_name: "Elena Petrova".into(),
            department: "Support".into(),
            region: "DE-BER".into(),
            base_salary: 1_180_000,
            bonus: 95_000,
            tax_id_last4: "6042".into(),
        },
        PayrollRow {
            employee_id: "E-1012".into(),
            employee_name: "Nikhil Bansal".into(),
            department: "Data".into(),
            region: "IN-HR".into(),
            base_salary: 2_080_000,
            bonus: 265_000,
            tax_id_last4: "8126".into(),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DepartmentAggregate {
    pub count: usize,
    pub mean_base_salary: f64,
    pub mean_total_comp: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PayrollAggregates {
    pub record_count: usize,
    pub mean_base_salary: f64,
    pub mean_bonus: f64,
    pub mean_total_comp: f64,
    pub min_base_salary: u64,
    pub max_base_salary: u64,
    pub by_department: BTreeMap<String, DepartmentAggregate>,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

pub fn compute_aggregates(rows: &[PayrollRow]) -> PayrollAggregates {
    let n = rows.len();
    let mut sum_base = 0u64;
    let mut sum_bonus = 0u64;
    let mut min_b = u64::MAX;
    let mut max_b = 0u64;
    let mut dept_sums: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();

    for r in rows {
        let total = r.base_salary + r.bonus;
        sum_base += r.base_salary;
        sum_bonus += r.bonus;
        min_b = min_b.min(r.base_salary);
        max_b = max_b.max(r.base_salary);
        let entry = dept_sums.entry(r.department.clone()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += r.base_salary;
        entry.2 += total;
    }

    let mut by_department = BTreeMap::new();
    for (dept, (cnt, sb, st)) in dept_sums {
        by_department.insert(
            dept,
            DepartmentAggregate {
                count: cnt,
                mean_base_salary: if cnt > 0 {
                    round2(sb as f64 / cnt as f64)
                } else {
                    0.0
                },
                mean_total_comp: if cnt > 0 {
                    round2(st as f64 / cnt as f64)
                } else {
                    0.0
                },
            },
        );
    }

    PayrollAggregates {
        record_count: n,
        mean_base_salary: if n > 0 {
            round2(sum_base as f64 / n as f64)
        } else {
            0.0
        },
        mean_bonus: if n > 0 {
            round2(sum_bonus as f64 / n as f64)
        } else {
            0.0
        },
        mean_total_comp: if n > 0 {
            round2((sum_base + sum_bonus) as f64 / n as f64)
        } else {
            0.0
        },
        min_base_salary: if n > 0 { min_b } else { 0 },
        max_base_salary: max_b,
        by_department,
    }
}

/// Compute scoped result. `FullRaw` includes decrypted individual records; `AggregateOnly`
/// includes ONLY aggregate statistics. Scope enforcement against `requested` vs `granted`
/// scope happens in the enclave runtime (Nov 16); this helper provides the pure transforms.
pub fn compute_full_raw(rows: &[PayrollRow]) -> Value {
    json!({
        "scope": SCOPE_TAG_RAW,
        "aggregates": compute_aggregates(rows),
        "rows": rows,
    })
}

pub fn compute_aggregate_only(rows: &[PayrollRow]) -> Value {
    json!({
        "scope": SCOPE_TAG_AGG,
        "aggregates": compute_aggregates(rows),
        "rows": Value::Null,
        "rows_redacted_reason": "Key envelope granted with AggregateOnly scope",
    })
}

pub const SCOPE_TAG_RAW: &str = "FullRaw";
pub const SCOPE_TAG_AGG: &str = "AggregateOnly";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_match_manual_math_and_raw_includes_rows() {
        let rows = sample_payroll_dataset();
        assert_eq!(rows.len(), 12);
        let agg = compute_aggregates(&rows);
        assert_eq!(agg.record_count, 12);
        let sum: u64 = rows.iter().map(|r| r.base_salary).sum();
        assert_eq!(agg.mean_base_salary, round2(sum as f64 / 12.0));
        let raw = compute_full_raw(&rows);
        assert_eq!(raw["rows"].as_array().unwrap().len(), 12);

        let only = compute_aggregate_only(&rows);
        assert!(only["rows"].is_null());
        assert!(only["aggregates"]["record_count"] == json!(12));
        assert!(only["aggregates"].get("rows").is_none());
    }
}
