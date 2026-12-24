import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
// The production build uses relative static assets served directly by Rust.
export default defineConfig({plugins:[react()],base:'/',build:{target:'es2022',sourcemap:false,assetsDir:'assets'}});
