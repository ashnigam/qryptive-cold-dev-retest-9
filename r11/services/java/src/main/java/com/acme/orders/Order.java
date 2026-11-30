package com.acme.orders;

import java.time.Instant;

public record Order(long id, long customerId, long totalCents, Instant createdAt) {
    public boolean isLarge() { return totalCents > 100_000; }
}
