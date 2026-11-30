package main

import (
	"encoding/json"
	"net/http"
)

type Order struct {
	ID    int64 `json:"id"`
	Total int64 `json:"total_cents"`
}

func getOrder(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(Order{ID: 1, Total: 4200})
}
