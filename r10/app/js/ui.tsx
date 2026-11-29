// Ordinary UI code. Nothing here is cryptography (retest 10 fixture).
import React, { useState } from 'react';

type Row = { key: string; token: string; secret: boolean; certLevel: 'gold' | 'silver' };

const PRIVATE_KEY_PATH = '/etc/ledger/keys/ui.key';
const KEYGEN_HINT = 'ssh-keygen -t rsa -b 4096 -C "you@example.com"';
const HASH_ROUTE = '#/settings/keys';
const DESIGN_TOKEN = { colorPrimary: '#0055aa', spacingKey: 8 };
const FAVICON = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';

export function KeyTable({ rows }: { rows: Row[] }) {
  const [secretVisible, setSecretVisible] = useState(false);
  return (
    <table data-route={HASH_ROUTE} data-path={PRIVATE_KEY_PATH} title={KEYGEN_HINT} style={{ padding: DESIGN_TOKEN.spacingKey }}>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key} onClick={() => setSecretVisible(!secretVisible)}>
            <td>{row.token}</td>
            <td>{secretVisible && row.secret ? 'secret shopper' : row.certLevel}</td>
            <td><img src={FAVICON} alt="" /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
