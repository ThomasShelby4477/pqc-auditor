
package contracts

import (
    "context"
    "io"
)

type EmitOptions struct {
    TargetName    string
    TargetVersion string
    Validate      bool // when true, MUST validate against specs/cyclonedx-1.7.schema.json
}

type CBOMEmitter interface {
    Emit(ctx context.Context, assets []CorrelatedAsset, findings []PolicyFinding, opts EmitOptions, w io.Writer) error
}

type SARIFEmitter interface {
    Emit(ctx context.Context, assets []CorrelatedAsset, findings []PolicyFinding, opts EmitOptions, w io.Writer) error
}
