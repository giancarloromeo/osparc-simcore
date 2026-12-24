import json
from pathlib import Path
from pprint import pformat

import pytest
from cloudpickle import dumps, loads
from dask_task_models_library.container_tasks.io import (
    FilePortSchema,
    FileUrl,
    TaskInputData,
    TaskOutputData,
    TaskOutputDataSchema,
)
from faker import Faker


def _create_fake_outputs(
    schema: TaskOutputDataSchema,
    *,
    output_folder: Path,
    set_optional_field: bool,
    faker: Faker,
) -> str | None:
    jsonable_data = {}
    for key, value in schema.items():
        if not value.required and not set_optional_field:
            continue

        if isinstance(value, FilePortSchema):
            # a file shall be present
            a_file = output_folder / (value.mapping or key)
            a_file.write_text(faker.text(max_nb_chars=450))
            assert a_file.exists()
        else:
            jsonable_data[key] = "some value just for testing, does not represent any kind of type"
    if jsonable_data:
        output_file = output_folder / faker.file_name()
        with output_file.open("wt") as fp:
            json.dump(jsonable_data, fp)
        assert output_file.exists()
        return output_file.name
    return None


@pytest.mark.parametrize("optional_fields_set", [True, False])
def test_create_task_output_from_task_with_optional_fields_as_required(
    tmp_path: Path, optional_fields_set: bool, faker: Faker
):
    for schema_example in TaskOutputDataSchema.model_json_schema()["examples"]:
        task_output_schema = TaskOutputDataSchema.model_validate(schema_example)
        outputs_file_name = _create_fake_outputs(
            task_output_schema,
            output_folder=tmp_path,
            set_optional_field=optional_fields_set,
            faker=faker,
        )
        assert outputs_file_name
        task_output_data = TaskOutputData.from_task_output(
            schema=task_output_schema,
            output_folder=tmp_path,
            output_file_ext=outputs_file_name,
        )
        assert task_output_data

        for key, value in task_output_schema.items():
            if not value.required and not optional_fields_set:
                assert task_output_data.get(key) is None
            if value.required or optional_fields_set:
                assert task_output_data.get(key) is not None


def test_create_task_output_from_task_throws_when_there_are_missing_files(tmp_path: Path, faker: Faker):
    task_output_schema = TaskOutputDataSchema.model_validate(
        {
            "required_file_output": {
                "required": True,
                "url": "s3://some_file_url",
                "mapping": "the_output_filename",
            },
        }
    )

    with pytest.raises(ValueError, match=r"Could not locate .+"):
        TaskOutputData.from_task_output(
            schema=task_output_schema,
            output_folder=tmp_path,
            output_file_ext=faker.file_name(),
        )


def test_create_task_output_from_task_does_not_throw_when_there_are_optional_missing_files(
    tmp_path: Path, faker: Faker
):
    task_output_schema = TaskOutputDataSchema.model_validate(
        {
            "optional_file_output": {
                "required": False,
                "url": "s3://another_file_url",
                "mapping": "the_output_filename",
            },
        }
    )

    task_output_data = TaskOutputData.from_task_output(
        schema=task_output_schema,
        output_folder=tmp_path,
        output_file_ext=faker.file_name(),
    )
    assert len(task_output_data) == 0


def test_create_task_output_from_task_throws_when_there_are_entries(tmp_path: Path, faker: Faker):
    task_output_schema = TaskOutputDataSchema.model_validate(
        {
            "some_output": {
                "required": True,
            },
        }
    )

    with pytest.raises(ValueError, match=r"Could not locate .+"):
        TaskOutputData.from_task_output(
            schema=task_output_schema,
            output_folder=tmp_path,
            output_file_ext=faker.file_name(),
        )


def test_create_task_output_from_task_does_not_throw_when_there_are_optional_entries(tmp_path: Path, faker: Faker):
    task_output_schema = TaskOutputDataSchema.model_validate(
        {
            "some_output": {
                "required": False,
            },
        }
    )

    task_output_data = TaskOutputData.from_task_output(
        schema=task_output_schema,
        output_folder=tmp_path,
        output_file_ext=faker.file_name(),
    )
    assert len(task_output_data) == 0


@pytest.mark.parametrize(
    "model_cls",
    [
        TaskInputData,
        TaskOutputDataSchema,
        TaskOutputData,
    ],
)
def test_objects_are_compatible_with_dask_requirements(model_cls, model_cls_examples):
    # NOTE: fcts could also be passed through the same test
    for name, example in model_cls_examples.items():
        print(name, ":", pformat(example))

        model_instance = model_cls.model_validate(example)
        reloaded_instance = loads(dumps(model_instance))
        assert reloaded_instance == model_instance


@pytest.mark.parametrize("model_cls", [TaskInputData, TaskOutputData])
@pytest.mark.parametrize(
    "file_url_lookalike",
    [
        {"url": "https://some_file_url"},
        {"url": "https://some_file_url", "file_mapping": "/some/absolute/path"},
        {"url": "https://some_file_url", "file_mapping": "../some_file_name.txt", "file_mime_type": "text/plain"},
    ],
)
def test_object_that_looks_like_a_file_url_remains_plain_data(
    model_cls: type[TaskInputData | TaskOutputData], file_url_lookalike: dict[str, str]
):
    # the value of an object port (e.g. ref_contentSchema) is data of the user: it SHALL not become a file to transfer
    file_url = FileUrl.model_validate(file_url_lookalike)
    model_instance = model_cls.model_validate({"object_port": file_url_lookalike, "file_port": file_url})

    assert not isinstance(model_instance["object_port"], FileUrl)
    assert model_instance["object_port"] == file_url_lookalike
    assert model_instance["file_port"] is file_url

    reloaded_instance = loads(dumps(model_instance))
    assert reloaded_instance == model_instance
    assert isinstance(reloaded_instance["file_port"], FileUrl)


def test_create_task_output_from_task_only_file_ports_are_file_urls(tmp_path: Path):
    task_output_schema = TaskOutputDataSchema.model_validate(
        {
            "object_output": {"required": True},
            "file_output": {"required": True, "url": "s3://some_file_url", "mapping": "the_output_filename"},
            "optional_file_output": {"required": False, "url": "s3://another_file_url"},
        }
    )
    # these values are written by the service: they SHALL not choose which file the sidecar uploads nor its target
    file_url_lookalike = {"url": "https://some_other_url", "file_mapping": "../some_other_file"}
    (tmp_path / "outputs.json").write_text(
        json.dumps({"object_output": file_url_lookalike, "optional_file_output": file_url_lookalike})
    )
    (tmp_path / "the_output_filename").write_text("some file content")

    task_output_data = TaskOutputData.from_task_output(
        schema=task_output_schema,
        output_folder=tmp_path,
        output_file_ext="outputs.json",
    )

    assert task_output_data["object_output"] == file_url_lookalike
    assert task_output_data["optional_file_output"] == file_url_lookalike
    assert task_output_data["file_output"] == FileUrl.model_validate(
        {"url": "s3://some_file_url", "file_mapping": "the_output_filename"}
    )
    assert [k for k, v in task_output_data.items() if isinstance(v, FileUrl)] == ["file_output"]


def test_create_task_output_from_task_ignores_additional_entries(tmp_path: Path, faker: Faker):
    task_output_schema = TaskOutputDataSchema.model_validate(
        {
            "some_output_1": {
                "required": True,
            },
            "some_output_2": {
                "required": True,
            },
        }
    )
    output_file = _create_fake_outputs(
        task_output_schema,
        output_folder=tmp_path,
        set_optional_field=False,
        faker=faker,
    )
    assert output_file
    # Add more data to the output file to simulate additional entries
    file_path = tmp_path / output_file
    data = json.loads(file_path.read_text())
    # Ensure the file contains the expected keys first
    for key in task_output_schema:
        assert key in data
    # Add an extra key
    data["extra_key"] = "extra_value"
    file_path.write_text(json.dumps(data))

    task_output_data = TaskOutputData.from_task_output(
        schema=task_output_schema,
        output_folder=tmp_path,
        output_file_ext=output_file,
    )
    # Only keys defined in the schema should be present
    assert set(task_output_data.keys()) == set(task_output_schema.keys()), "Should only contain the expected keys"
