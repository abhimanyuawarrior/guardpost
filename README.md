# GuardPost - Security guard management (Streamlit + SQLite + Firebase)

## Run
```
python -m venv .venv
.venv\Scripts\activate        # Windows   (Mac/Linux: source .venv/bin/activate)
pip install -r requirements.txt
streamlit run app.py
```
Login: `admin` / `Admin@123` (change it in Settings).

## Guard location and optional Firebase sync

Guard check-in and check-out require the browser/device location. Attendance and location records are saved to the local SQLite database, so Firebase credentials are not required for attendance. Live positions and movement history use those local records when Firebase is not configured.

To additionally sync location history and latest positions to Cloud Firestore, enable Firestore for project `security-guard-8a278` and configure a Firebase service-account JSON file without committing it:

```powershell
$env:FIREBASE_SERVICE_ACCOUNT_PATH = "C:\secure\firebase-service-account.json"
streamlit run app.py
```

Keep the service-account file outside the repository. `FIREBASE_PROJECT_ID` can override the project ID if needed.
If Firebase sync is unavailable, the app still records attendance and location locally and reports the sync status.

Location access requires browser permission and a secure context (HTTPS, or localhost). Guards should use their own device when marking attendance.

## Adding a site

In the Sites page, paste a Google Maps share link to use its coordinates. If the link cannot provide coordinates, enter latitude and longitude manually. Short Google Maps links are resolved when the app server has internet access; manual coordinates remain available as a fallback. Each site's boundary radius is configurable from the Sites page and defaults to 300 metres for new sites. Check-in and check-out locations are both recorded; locations outside the site's radius are marked "Outside" but do not block attendance.

## Data

The SQLite database is created as `guardpost.db` beside `app.py`. Firebase, when configured, stores each location event in `guard_location_history` and the most recent location per guard in `guard_locations`.

The first login is `admin` / `Admin@123`; change it in Settings.
```
