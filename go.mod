module pqc-auditor

go 1.27.5

require (
	github.com/pavlo-v-chernykh/keystore-go/v4 v4.6.0
	software.sslmate.com/src/go-pkcs12 v0.8.0
)

require golang.org/x/crypto v0.11.0 // indirect

replace software.sslmate.com/src/go-pkcs12 => ./third_party/go-pkcs12

replace github.com/pavlo-v-chernykh/keystore-go/v4 => ./third_party/keystore-go
