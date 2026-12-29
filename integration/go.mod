module github.com/BabeRuka/systemroles-go/integration

go 1.26

require (
	github.com/BabeRuka/systemroles-go v0.0.0
	github.com/go-chi/chi/v5 v5.5.0
	github.com/go-sql-driver/mysql v1.10.1
	github.com/jackc/pgx/v5 v5.14.1
	github.com/lib/pq v1.12.3
	github.com/mattn/go-sqlite3 v1.14.55
)

replace github.com/BabeRuka/systemroles-go => ../
