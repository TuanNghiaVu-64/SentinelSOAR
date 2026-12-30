import { BrowserRouter } from 'react-router-dom';
import { ApiKeyProvider } from './context/ApiKeyContext';
import { AppRoutes } from './routes/AppRoutes';

export function App() {
  return (
    <ApiKeyProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </ApiKeyProvider>
  );
}

export default App;
