// This module is scanned, not deployed or executed.
package main
import "github.com/golang-jwt/jwt/v5"
func main(){_ = jwt.New(jwt.SigningMethodHS256)}
