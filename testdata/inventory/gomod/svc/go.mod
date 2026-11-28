module example.com/svc

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/crypto v0.17.0 // indirect
	github.com/old/thing v1.0.0
	github.com/local/lib v0.1.0
	github.com/excluded/mod v1.2.0
)

require github.com/sirupsen/logrus v1.9.3

replace github.com/old/thing => github.com/new/thing v1.1.0

replace github.com/local/lib => ../lib

exclude github.com/excluded/mod v1.2.0
