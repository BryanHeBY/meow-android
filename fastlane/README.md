# meowz-android Google Play tooling

The Play lane uses the Full application's existing ID, `io.github.bryanheby.meowz`. It requires a Play Console listing, an upload key for that application, and a service account key at `fastlane/play-store-key.json`.

Build the signed application bundle locally before using an uploaded-bundle lane.

```sh
./gradlew :mobile:bundlePlayRelease -PCARGO_PROFILE=release -PZEROTIER=true
bundle exec fastlane android internal
```

Fastlane stages the Gradle bundle as `build/releases/meowz-android-full-play.aab` before uploading. Available tracks are `internal`, `alpha`, and `beta`. The `production` lane promotes an existing version code from internal testing, while `production_rollout` uploads the staged bundle directly. The `metadata` lane uploads listing metadata without an application bundle.

GitHub APK releases are handled by [the release workflow](../.github/workflows/release.yml).
