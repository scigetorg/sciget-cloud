library(shiny)

# Use only aggregate results published by the Ares reporting job.
read_releases <- function(path) {
  index <- jsonlite::read_json(path)
  rows <- lapply(index$sources, function(source) {
    do.call(rbind, lapply(source$releases, function(release) {
      data.frame(
        source = source$cdm_source_name,
        release = release$release_name,
        people = release$count_person,
        checks = if (is.null(release$count_data_quality_checks)) NA else release$count_data_quality_checks,
        failures = if (is.null(release$count_data_quality_issues)) NA else release$count_data_quality_issues
      )
    }))
  })
  do.call(rbind, rows)
}

ui <- fluidPage(
  titlePanel("OMOP training reports"),
  selectInput("source", "Data source", choices = NULL),
  tableOutput("summary"),
  helpText("Person totals include all published persons. Individual birth-year groups may be suppressed.")
)

server <- function(input, output, session) {
  releases <- reactiveFileReader(60000, session, "/var/lib/ares-data/index.json",
                                read_releases)
  observeEvent(releases(), {
    updateSelectInput(session, "source", choices = unique(releases()$source))
  })
  output$summary <- renderTable({
    req(input$source)
    rows <- releases()
    rows[rows$source == input$source, c("release", "people", "checks", "failures")]
  }, digits = 0, na = "Unavailable")
}

shinyApp(ui, server)
