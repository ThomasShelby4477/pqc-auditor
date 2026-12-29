package policy

import (
	"fmt"
	"math"

	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func CalculateMosca(input contracts.MoscaInput) (contracts.MoscaResult, error) {
	x, y, z := input.DataShelfLifeYears, input.MigrationTimeYears, input.QuantumHorizonYears
	for _, n := range []float64{x, y, z} {
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
			return contracts.MoscaResult{}, fmt.Errorf("Mosca inputs must be finite nonnegative years")
		}
	}
	sum := x + y
	if math.IsInf(sum, 0) {
		return contracts.MoscaResult{}, fmt.Errorf("Mosca X + Y exceeds the supported range")
	}
	margin := z - sum
	return contracts.MoscaResult{
		Input: input, Urgent: sum > z, MarginYears: margin,
		FormulaTrace: fmt.Sprintf("X + Y > Z: %g + %g = %g; %g > %g = %t; Z - (X + Y) = %g years", x, y, sum, sum, z, sum > z, margin),
	}, nil
}
