/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          '"IBM Plex Sans"',
          '-apple-system',
          'BlinkMacSystemFont',
          '"Segoe UI"',
          'sans-serif',
        ],
        mono: [
          '"IBM Plex Mono"',
          'ui-monospace',
          'SFMono-Regular',
          'Menlo',
          'Consolas',
          'monospace',
        ],
      },
      colors: {
        paper: '#FFFFFF',
        rail: '#F4F3EF',
        well: '#F9F8F5',
        ink: '#141413',
        secondary: '#57534E',
        muted: '#78716C',
        rule: '#E4E1DA',
        'rule-strong': '#CFCBC2',
        signal: {
          ok: '#0F766E',
          warn: '#A16207',
          err: '#B91C1C',
          info: '#0F4C81',
        },
      },
      boxShadow: {
        hairline: '0 1px 0 0 rgba(20, 20, 19, 0.04)',
        popover: '0 8px 24px -4px rgba(20, 20, 19, 0.08), 0 2px 6px -1px rgba(20, 20, 19, 0.04)',
      },
    },
  },
  plugins: [],
};
