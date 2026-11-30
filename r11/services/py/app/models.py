from dataclasses import dataclass
from datetime import datetime


@dataclass
class Order:
    id: int
    customer_id: int
    total_cents: int
    created_at: datetime

    def is_large(self) -> bool:
        return self.total_cents > 100_000
