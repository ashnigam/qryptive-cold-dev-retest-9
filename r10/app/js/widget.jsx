import { createHash } from 'crypto';

export function Avatar({ email }) {
  const gravatar = createHash('md5').update(email.trim().toLowerCase()).digest('hex');
  return <img key={email} src={`https://www.gravatar.com/avatar/${gravatar}`} alt="" />;
}
