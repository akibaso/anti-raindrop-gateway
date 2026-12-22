.PHONY: build test vet render-nft install check-scripts check-sanitize clean

build:
	@mkdir -p bin
	go build -o bin/dpi-shaper ./cmd/dpi-shaper

test:
	go test -race -cover -count=1 ./...

vet:
	go vet ./...

render-nft:
	./scripts/render-nft.sh

install: build
	install -Dm755 bin/dpi-shaper /usr/local/bin/dpi-shaper
	install -Dm644 configs/gateway.env.example /etc/anti-raindrop-gateway/gateway.env.example

check-scripts:
	@for f in scripts/*.sh; do bash -n "$$f"; done
	@python3 -m py_compile scripts/*.py

check-sanitize: clean
	@python3 scripts/check-sanitize.py

clean:
	@rm -rf bin dpi-shaper
	@find scripts -type f -name '*.pyc' -delete
	@rmdir scripts/__pycache__ 2>/dev/null || true
