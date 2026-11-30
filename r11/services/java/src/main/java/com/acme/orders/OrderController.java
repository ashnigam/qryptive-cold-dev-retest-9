package com.acme.orders;

import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    @GetMapping("/orders/{id}")
    public Order get(@PathVariable long id) {
        return new Order(id, 1L, 4200L, java.time.Instant.now());
    }
}
