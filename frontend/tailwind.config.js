/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'Avenir', 'Helvetica', 'Arial', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      colors: {
        canvas: '#090d16',
        panel: '#111827',
        border: '#1f2937',
        text: '#d7e0ee',
        muted: '#8b5cf6'
      },
      boxShadow: {
        'blue-glow': '0 0 30px rgba(34, 211, 238, 0.12)',
      },
    },
  },
  plugins: [],
}
