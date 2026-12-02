"""JH404: a Dockerfile base image that is not pinned by digest, at info whatever its tag.

Every container image is on the lower rung of the pinning ladder: some ways of running containers at scale call for
`latest` on purpose. The message says which kind it is: the latest tag, no tag, a build argument, or a version tag.

A Containerfile (Podman's name for the same file) and a file named dockerfile in lower case were not read as
Dockerfiles at all, so none of the Dockerfile rules saw them."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_core
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def base_findings(text, name="Dockerfile"):
    sf = source_from_text(name, "/fixture/" + name, text)
    return [(f.line, f.severity, f.message) for f in scan_sources([sf], ScanOptions(rule_ids={"JH404"})).findings
            if f.rule == "JH404"]


class LatestAndUntagged(unittest.TestCase):
    def test_latest_is_info_and_says_so(self):
        for line in ("FROM python:latest", "from python:latest", "FROM --platform=linux/amd64 node:latest",
                     "FROM docker.io/library/nginx:latest", 'FROM "python:latest"', "FROM python:LATEST AS build",
                     "FROM registry.example.invalid:5000/team/app:latest"):
            with self.subTest(line=line):
                found = base_findings(line + "\nRUN true\n")
                self.assertEqual([(n, s) for n, s, _ in found], [(1, "info")])
                self.assertIn("uses the latest tag", found[0][2])

    def test_no_tag_is_info_and_says_so(self):
        for line in ("FROM ubuntu", "FROM docker.io/library/ubuntu", "FROM registry.example.invalid:5000/team/app"):
            with self.subTest(line=line):
                found = base_findings(line + "\n")
                self.assertEqual([(n, s) for n, s, _ in found], [(1, "info")])
                self.assertIn("has no tag", found[0][2])

    def test_a_version_tag_is_info(self):
        for line in ("FROM python:3.12", "FROM node:20.11.1-alpine", "FROM registry.example.invalid:5000/app:1.4.2"):
            with self.subTest(line=line):
                found = base_findings(line + "\n")
                self.assertEqual([(n, s) for n, s, _ in found], [(1, "info")])
                self.assertIn("mutable tag", found[0][2])

    def test_a_digest_a_stage_and_scratch_are_not_reported(self):
        self.assertEqual(base_findings("FROM python:3.12@sha256:" + "0" * 64 + "\n"), [])
        self.assertEqual(base_findings("FROM scratch\n"), [])
        found = base_findings("FROM node:latest AS build\nRUN true\nFROM build\n")
        self.assertEqual([(n, s) for n, s, _ in found], [(1, "info")])
        self.assertIn("uses the latest tag", found[0][2])

    def test_every_stage_is_reported(self):
        found = base_findings("FROM node:latest AS build\nRUN true\nFROM nginx\nCOPY --from=build /a /b\n")
        self.assertEqual([(n, s) for n, s, _ in found], [(1, "info"), (3, "info")])
        self.assertIn("uses the latest tag", found[0][2])
        self.assertIn("has no tag", found[1][2])


class BuildArguments(unittest.TestCase):
    """ARG NAME=default above the first FROM is what the name stands for when the build gives no value."""

    def test_a_default_of_latest_is_info_and_says_so(self):
        for text in ("ARG TAG=latest\nFROM node:${TAG}\n", "ARG TAG=latest\nFROM node:$TAG\n",
                     "ARG BASE=python\nARG TAG\nFROM ${BASE}:${TAG:-latest}\n", 'ARG IMAGE="ubuntu"\nFROM ${IMAGE}\n'):
            with self.subTest(text=text):
                found = base_findings(text)
                self.assertEqual([s for _, s, _ in found], ["info"])
                self.assertIn("by the default of its build argument", found[0][2])

    def test_a_default_that_is_a_version_is_info(self):
        found = base_findings("ARG NODE_VERSION=20.11.1\nFROM node:${NODE_VERSION}-alpine\n")
        self.assertEqual([s for _, s, _ in found], ["info"])
        self.assertIn("mutable tag", found[0][2])

    def test_an_argument_with_no_default_is_not_guessed(self):
        for text in ("ARG TAG\nFROM node:$TAG\n", "FROM node:${TAG}\n", "ARG TAG=\nFROM node:${TAG}\n"):
            with self.subTest(text=text):
                found = base_findings(text)
                self.assertEqual([s for _, s, _ in found], ["info"])
                self.assertIn("its tag is a build argument", found[0][2])

    def test_an_argument_after_the_first_stage_is_not_a_default_for_a_base(self):
        found = base_findings("FROM alpine:3.20\nARG TAG=latest\nFROM node:${TAG}\n")
        self.assertEqual([(n, s) for n, s, _ in found], [(1, "info"), (3, "info")])
        self.assertIn("its tag is a build argument", found[1][2])

    def test_a_default_that_names_an_earlier_stage_or_scratch_is_no_image(self):
        found = base_findings("ARG RUNTIME=base\nFROM node:20.11.1 AS base\nRUN true\nFROM ${RUNTIME}\nRUN true\n")
        self.assertEqual([(n, s) for n, s, _ in found], [(2, "info")])
        self.assertEqual(base_findings("ARG BASE=scratch\nFROM ${BASE}\n"), [])
        # a default that names a stage defined LATER is an image pulled from a registry, as for a literal name
        found = base_findings("ARG RUNTIME=later\nFROM ${RUNTIME}\nRUN true\nFROM alpine:3.20 AS later\n")
        self.assertEqual([(n, s) for n, s, _ in found], [(2, "info"), (4, "info")])
        self.assertIn("has no tag by the default of its build argument", found[0][2])

    def test_a_default_holding_a_digest_is_pinned(self):
        self.assertEqual(base_findings("ARG BASE=python@sha256:" + "0" * 64 + "\nFROM ${BASE}\n"), [])


class WhichFilesAreDockerfiles(unittest.TestCase):
    def test_names(self):
        for name in ("Dockerfile", "Dockerfile.dev", "app.Dockerfile", "api.dockerfile", "Containerfile",
                     "Containerfile.prod", "sandbox.Containerfile", "dockerfile", "containerfile",
                     "docker/prod/Dockerfile"):
            with self.subTest(name=name):
                self.assertEqual(jh_core.detect_lang(name), "docker")
                self.assertEqual([s for _, s, _ in base_findings("FROM python:latest\n", name)], ["info"])

    def test_a_source_file_about_dockerfiles_is_not_one(self):
        for name in ("dockerfile.js", "dockerfile.md", "dockerfile.test.ts", "containerfile.py", "Dockerfiles.md",
                     "my-dockerfile-notes.txt"):
            with self.subTest(name=name):
                self.assertNotEqual(jh_core.detect_lang(name), "docker")


if __name__ == "__main__":
    unittest.main()
