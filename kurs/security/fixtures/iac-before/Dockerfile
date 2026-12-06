# Isolated deliberately unsafe build configuration, only scanned.
FROM golang:1.27.1-bookworm
WORKDIR /app
COPY . .
USER root
CMD ["go", "run", "."]
