package com.acme.orders;

import org.junit.jupiter.api.Test;

class KeyServiceTest {
    @Test
    void serviceKeyIsLarge() throws Exception {
        // 1024 was removed from policy; this asserts 4096
        assert new KeyService().serviceKey().getPublic().getEncoded().length > 500;
    }
}
