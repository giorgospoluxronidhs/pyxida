import { Link } from "react-router-dom";

export function ForbiddenPage() {
  return (
    <div className="center-page">
      <div className="card narrow">
        <h1>Access denied</h1>
        <p>Your role does not have permission to view this page. The server enforces the same rule for every API call.</p>
        <Link to="/" className="btn">Back to start</Link>
      </div>
    </div>
  );
}
