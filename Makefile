.PHONY: validate-cbom
validate-cbom:
	go test -count=1 ./internal/cdxschema ./internal/emit ./cmd/pqc-audit
