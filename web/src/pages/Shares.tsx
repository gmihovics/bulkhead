import { Text } from '@mantine/core';
import { Section } from '../components/Section';
import { ShareList } from '../components/Sharing';

export function Shares() {
  return (
    <Section title="Shares">
      <Text size="sm" c="dimmed" mb="md">
        Links that give someone one sandbox's status, logs and a terminal. Create them on a sandbox's page. Revoking
        closes open terminals within seconds.
      </Text>
      <ShareList />
    </Section>
  );
}
