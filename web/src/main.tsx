import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Badge, MantineProvider, createTheme } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import '@mantine/core/styles.css';
import '@mantine/notifications/styles.css';
import { adoptShareFromURL, adoptTokenFromURL, isShareMode } from './api';
import { App } from './App';
import { ShareApp } from './ShareApp';

const share = isShareMode();
if (share) adoptShareFromURL();
else adoptTokenFromURL();

// Badges show hostnames and sandbox names, which are case-sensitive.
const theme = createTheme({
  components: { Badge: Badge.extend({ defaultProps: { tt: 'none' } }) },
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <MantineProvider theme={theme} defaultColorScheme="auto">
      <Notifications position="top-right" />
      {share ? <ShareApp /> : <App />}
    </MantineProvider>
  </StrictMode>,
);
