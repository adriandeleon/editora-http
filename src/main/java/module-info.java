/** The {@code .http} file engine shared by Editora and Arana. */
module com.editora.http {
    requires static org.jspecify;
    requires static javafx.graphics;
    requires java.net.http;
    requires com.fasterxml.jackson.databind;
    requires com.fasterxml.jackson.dataformat.yaml;

    exports com.editora.http;
    exports com.editora.http.support;
    exports com.editora.http.history;

    opens com.editora.http.history to com.fasterxml.jackson.databind;
}
