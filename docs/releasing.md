# Releasing FateMap

## The PyPI package

Publishing a GitHub Release uploads the package. There is no PyPI token to store or leak: PyPI trusts this repository's `publish.yml` workflow directly ("trusted publishing").

### One-time setup

1. Sign in at [pypi.org](https://pypi.org/account/register/) (register, verify your email, and turn on two-factor authentication if you haven't).
2. Open [pypi.org/manage/account/publishing](https://pypi.org/manage/account/publishing/). Under "Add a new pending publisher", on the GitHub tab, enter exactly:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `fatemap` |
   | Owner | `RunTimeAdmin` |
   | Repository name | `fatemap` |
   | Workflow name | `publish.yml` |
   | Environment name | `pypi` |

3. Click **Add**.

This does **not** reserve the name. The first upload does. If someone else registers `fatemap` first, the pending publisher stops working.

Recommended: in the GitHub repo, go to Settings > Environments > New environment, name it `pypi`, and add yourself under "Required reviewers". Every upload then waits for your click. Leave "Prevent self-review" off, or you can't approve your own release.

### Each release

1. Change `__version__` in `src/fatemap/__init__.py` (the only place the version lives) and merge it to `main`. The first release, 0.1.0, is already set.
2. Check that CI on `main` is green.
3. Open [a new release](https://github.com/RunTimeAdmin/fatemap/releases/new). Create the tag `v` + the version, such as `v0.1.0`, on `main`, then click **Publish release**.
4. Watch the [Publish workflow](https://github.com/RunTimeAdmin/fatemap/actions/workflows/publish.yml). It builds, tests and uploads. If the tag and version don't match, it stops before uploading.
5. Check it from a clean environment: `pipx install fatemap`, then `fatemap --version`.

**A version number can only be used once**, even if you delete the release. To fix a bad one, "yank" it on PyPI and publish the next number.

## Updating fatemap.dev

The site is the `site/` folder, uploaded as it is to `domains/fatemap.dev/public_html` on Hostinger. Upload only the files that changed, keep the folders, and send `index.html` and `.htaccess` last, after the files they use. Then clear the Hostinger cache.
