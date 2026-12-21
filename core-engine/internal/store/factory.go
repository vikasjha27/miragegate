package store

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// NewFromEnv builds the store described by the environment:
//
//	STORE_DRIVER=sqlite (default)  -> SQLiteStore  (SQLITE_PATH, WINDOW_MINUTES)
//	STORE_DRIVER=redis             -> RedisStore   (REDIS_URL, WINDOW_MINUTES)
func NewFromEnv() (StateStore, error) {
	driver := getenv("STORE_DRIVER", "sqlite")
	window := time.Duration(getenvInt("WINDOW_MINUTES", 10)) * time.Minute

	switch driver {
	case "sqlite", "":
		path := getenv("SQLITE_PATH", "data/miragegate.db")
		return NewSQLite(path, window)
	case "redis":
		return NewRedis(getenv("REDIS_URL", ""), window)
	default:
		return nil, fmt.Errorf("store: unknown STORE_DRIVER %q (want sqlite|redis)", driver)
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getenvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
