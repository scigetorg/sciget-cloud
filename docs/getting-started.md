# Start a research workspace

Open [SciGet Play](https://sciget.org/get-started/play/) and choose Australia,
or use the Hub link your workshop organiser gave you. You can run notebooks
in your browser without installing software on your computer.

## Sign in

Use the same sign-in method each time so you return to the same home folder.

- **AAF** lets you sign in through a participating university or research institution.
- **GitHub** is an option for collaborators. If the Hub asks for approval,
  sign in and complete the request form once. Use **View request status** or
  sign in again with the same account to check progress. You can update a
  pending request without creating another account.

If Home opens, choose **Start My Server**. If your server is running,
**My Server** takes you back to it. Save your work before switching environments.

## Choose your software and size

On **Server Options**, select a size and the **Notebook environment** for
your work. These examples use the Play Australia catalogue. Other Hubs and
workshops may offer different choices.

| What you want to do | Which environment to choose | Where to start |
| --- | --- | --- |
| Run Python or R analyses | Data Science (AI Ready) | Open a notebook or RStudio in JupyterLab. |
| Join an AI Ready workshop | Data Science (AI Ready) | Open **AI Ready Workshop** in the Launcher. |
| Explore synthetic health records | OMOP VRE | Search **Applications** for **OMOP Start Here**. |
| Work with neuroimaging tools | Neuroimaging | Open **Desktop** from the Launcher. |
| Explore tools across disciplines | All Domains | Browse the Launcher and Applications. |

For a class, use the size your instructor recommends. For a small notebook,
start with the smallest available size. Larger datasets may need more memory.
More CPUs help when your analysis can use them in parallel.

Check the environment, size and resource limits beside **Start**. A change
of size keeps your environment when available. If the Hub asks you to choose
again, select an available combination before starting. The first launch
can take a few minutes. Leave the progress page open.

## Run a first notebook

In JupyterLab, select **+** above the file browser and choose a Python
kernel under **Notebook**. Type `6 * 7` in the first cell, then press
**Shift + Enter**. You should see `42`. Check **Saving work and switching
environments** on Home. If your home folder survives a restart, save the
notebook there. Otherwise use your site's persistent storage. Reopen the
notebook from the file browser.

## Find your workshop

**AI Ready.** In JupyterLab, select **+** above the file browser to open the
Launcher. Scroll down to **AI Ready Workshop** and choose **JupyterLab** on
the workshop page. Open `01_getting_started_with_jupyterlab.ipynb` in
`ai-ready/notebooks` and select the AI Ready kernel. If your site offers
AI Ready as its own environment, you can open the workshop directly there.
You do not need to provision a separate virtual machine for this session.

Use **Airflow** for the pipeline exercise. To see experiments in **MLflow**,
choose **Model training** and then **Runs**. The list can be empty until
you run an exercise that logs an experiment.

**OMOP.** Follow the [private workshop copy instructions](../examples/omop-vre/workshop/START_HERE.md)
before editing notebooks. Open `Start here.ipynb` in your own copy.
Keep an existing copy if you have edited it. Use a separate folder to try
a newer workshop version. For `Longitudinal exercises.ipynb`, choose the
**OMOP (Python 3.13)** kernel. Use the supplied synthetic data for training.

## Stop, resume or switch

1. Save notebooks and other files to persistent storage. Unsaved edits, running
   kernels, terminals and files in `/tmp` can be lost when the server stops.
2. To change resources, look for **Resources** on Home. If **Apply now**
   is available, that change applies to the running session. Check the size
   again at your next start.
3. To finish or switch environments, choose **Stop My Server** on Home.
   Wait for **Start My Server** to appear. Start again and choose your software.
4. If JupyterLab restores a notebook from another environment, select a
   compatible kernel or return to the previous environment. Reopen the
   Launcher with **+** to start a new notebook.

## Access connected applications

On Hubs with connected applications, expand **Access to connected applications**
on Home. For project access, contact your project owner. Include the
application and project name. Keep private data and credentials out of the request.

- An empty **WEBKNOSSOS** folder can mean your team needs access to the dataset.
  Ask the owner to check your team membership and the dataset's sharing settings.
- **OpenMetadata** needs a verified email address. If your Hub sign-in supplies
  only a username, check which approved institutional sign-in to use. Switching
  accounts can open a different home folder.
- If **Data2Evidence** reports no job on a quality or characterization tab,
  use the **ARES** link when available. The published report can cover more
  people than a training dataset.

## Get help

- **Waiting for approval?** Sign in the same way and choose **View request
  status**. Your workshop organiser can confirm which account to use.
- **Can't find your software?** Check the [environment table](#choose-your-software-and-size).
  Changing size alone keeps your software selection when available.
- **A launch failed?** Return to Home and check for a notice. If the workspace
  ran out of memory, try a smaller analysis or choose a size with more memory.
  An interruption can have other causes. Try starting again once.
- **A notebook won't run?** Check the kernel in the top right of the notebook.
  Try the [first notebook](#run-a-first-notebook) in a new tab before changing
  environments. Save your work before stopping a server.

If you still need help, contact your workshop organiser, the person who
invited you or your workspace administrator. Include the time and time zone,
environment, size and error message. Remove personal data, tokens, private
links and research data before sharing any details. Keep account and access
requests out of public issue trackers.
