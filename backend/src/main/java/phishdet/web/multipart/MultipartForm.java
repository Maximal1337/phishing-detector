package phishdet.web.multipart;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What Werkzeug's parser gives the Flask app: request.form (fields) and request.files (files), each in the order of the
 * parts. A name is null when the part's Content-Disposition has no name parameter.
 */
public record MultipartForm(List<FormField> fields, List<FileStorage> files) {

    /** The form of a body that isn't multipart/form-data, or that the silent parser couldn't read. */
    public static final MultipartForm EMPTY = new MultipartForm(List.of(), List.of());

    public MultipartForm {
        fields = List.copyOf(fields);
        files = List.copyOf(files);
    }

    /** A part without a filename parameter: its text, decoded with the part's charset. */
    public record FormField(String name, String value) {
    }

    /** A part with a filename parameter (an empty one too): its bytes as sent, and its Content-Type header or null. */
    public record FileStorage(String name, String filename, byte[] content, String contentType) {
    }

    /**
     * request.form.get(name): the first field of that name. MultiDict.get returns self[key], which is the first value
     * (werkzeug 3.1.9 datastructures/structures.py:75-116, 226-237).
     */
    public Optional<String> value(String name) {
        return fields.stream().filter(f -> Objects.equals(f.name(), name)).map(FormField::value).findFirst();
    }

    /** request.files.get(name): the first file of that name, as for {@link #value}. */
    public Optional<FileStorage> file(String name) {
        return files.stream().filter(f -> Objects.equals(f.name(), name)).findFirst();
    }
}
