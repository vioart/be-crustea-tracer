package middleware

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func AuthRequired(jwtSecret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.TrimSpace(jwtSecret) == "" {
			c.JSON(http.StatusInternalServerError, gin.H{
				"message": "JWT secret is not configured",
			})
			c.Abort()
			return
		}

		authHeader := c.GetHeader("Authorization")

		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"message": "authorization header is required",
			})
			c.Abort()
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)

		if len(parts) != 2 ||
			!strings.EqualFold(parts[0], "Bearer") ||
			strings.TrimSpace(parts[1]) == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"message": "invalid authorization header",
			})
			c.Abort()
			return
		}

		tokenString := strings.TrimSpace(parts[1])

		token, err := jwt.Parse(
			tokenString,
			func(token *jwt.Token) (interface{}, error) {
				if token.Method != jwt.SigningMethodHS256 {
					return nil, jwt.ErrSignatureInvalid
				}

				return []byte(jwtSecret), nil
			},
			jwt.WithValidMethods([]string{
				jwt.SigningMethodHS256.Alg(),
			}),
			jwt.WithJSONNumber(),
		)

		if err != nil || token == nil || !token.Valid {
			c.JSON(http.StatusUnauthorized, gin.H{
				"message": "invalid or expired token",
			})
			c.Abort()
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{
				"message": "invalid token claims",
			})
			c.Abort()
			return
		}

		// Mengambil user ID dari JWT subject.
		sub, ok := claims["sub"]
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{
				"message": "user id is missing from token",
			})
			c.Abort()
			return
		}

		var userID int64

		switch value := sub.(type) {
		case json.Number:
			userID, err = value.Int64()

		case string:
			userID, err = strconv.ParseInt(value, 10, 64)

		case float64:
			// Kompatibilitas jika token sebelumnya menggunakan float64.
			if value != float64(int64(value)) {
				err = strconv.ErrSyntax
			} else {
				userID = int64(value)
			}

		default:
			err = strconv.ErrSyntax
		}

		if err != nil || userID <= 0 {
			c.JSON(http.StatusUnauthorized, gin.H{
				"message": "invalid user id in token",
			})
			c.Abort()
			return
		}

		c.Set("user_id", userID)

		if email, ok := claims["email"].(string); ok {
			c.Set("user_email", email)
		}

		if name, ok := claims["name"].(string); ok {
			c.Set("user_name", name)
		}

		if role, ok := claims["role"].(string); ok {
			c.Set("user_role", role)
		}

		c.Next()
	}
}

// ============================================
// USER CONTEXT HELPERS
// ============================================

func GetUserID(c *gin.Context) (int64, bool) {
	value, exists := c.Get("user_id")
	if !exists {
		return 0, false
	}

	userID, ok := value.(int64)
	return userID, ok
}

func GetUserEmail(c *gin.Context) (string, bool) {
	value, exists := c.Get("user_email")
	if !exists {
		return "", false
	}

	email, ok := value.(string)
	return email, ok
}

func GetUserName(c *gin.Context) (string, bool) {
	value, exists := c.Get("user_name")
	if !exists {
		return "", false
	}

	name, ok := value.(string)
	return name, ok
}

func GetUserRole(c *gin.Context) (string, bool) {
	value, exists := c.Get("user_role")
	if !exists {
		return "", false
	}

	role, ok := value.(string)
	return role, ok
}

func UserIDToString(c *gin.Context) string {
	userID, ok := GetUserID(c)
	if !ok {
		return ""
	}

	return strconv.FormatInt(userID, 10)
}

// ============================================
// ROLE AUTHORIZATION
// ============================================

func RequireRoles(allowedRoles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userRole, exists := GetUserRole(c)

		if !exists {
			c.JSON(http.StatusForbidden, gin.H{
				"message": "user role is missing",
			})
			c.Abort()
			return
		}

		for _, role := range allowedRoles {
			if userRole == role {
				c.Next()
				return
			}
		}

		c.JSON(http.StatusForbidden, gin.H{
			"message": "you do not have permission to access this resource",
		})
		c.Abort()
	}
}
